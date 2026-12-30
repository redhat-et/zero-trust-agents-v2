package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/redhat-et/zero-trust-agents-v2/internal/config"
	"github.com/redhat-et/zero-trust-agents-v2/internal/tokens"
)

// JWKSVerifier verifies SPIFFE JWT-SVIDs against the SPIRE OIDC JWKS.
type JWKSVerifier interface {
	VerifySVID(jwt string, subjectPrefix string) (tokens.Claims, error)
}

type server struct {
	cfg         *config.Config
	signer      *tokens.Signer
	jwks        JWKSVerifier
	subject     *tokens.JWKSVerifier
	mux         *http.ServeMux
	byUser      map[string]config.User
	agentScopes map[string][]string
	// Serves only the unauthenticated demo-subject-token endpoint, on a
	// port the deployment publishes loopback-only; mux (which carries
	// the authenticated /token) is what gets published beyond loopback.
	demoMux *http.ServeMux
	// rights is nil unless the mode for agents without a sandbox is on.
	rights *rightsFiles
}

// newServer indexes users and agent scopes up front so the exchange
// handlers never rescan the config per request.
func newServer(cfg *config.Config, jwks JWKSVerifier, signer *tokens.Signer) *server {
	agentScopes := make(map[string][]string, len(cfg.Agents))
	for _, a := range cfg.Agents {
		agentScopes[a.Audience] = a.Scopes
	}
	s := &server{
		cfg:         cfg,
		signer:      signer,
		jwks:        jwks,
		mux:         http.NewServeMux(),
		byUser:      make(map[string]config.User),
		agentScopes: agentScopes,
		demoMux:     http.NewServeMux(),
	}
	for _, u := range cfg.Users {
		s.byUser[u.ID] = u
	}
	if cfg.SubjectTokenJWKSURL != "" {
		s.subject = tokens.NewJWKSVerifier(cfg.SubjectTokenJWKSURL)
	}
	if cfg.DelegationsFile != "" {
		s.rights = newRightsFiles(cfg.UsersFile, cfg.DelegationsFile)
	}
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /.well-known/jwks.json", s.handleJWKS)
	s.mux.HandleFunc("POST /token", s.handleToken)
	s.demoMux.HandleFunc("GET /healthz", s.handleHealthz)
	s.demoMux.HandleFunc("GET /demo-subject-token", s.handleSubjectToken)
	return s
}

// NewServer builds the token issuer's main listener: the authenticated
// /token endpoint, safe to publish beyond loopback.
func NewServer(cfg *config.Config, jwks JWKSVerifier, signer *tokens.Signer) *http.Server {
	s := newServer(cfg, jwks, signer)
	return &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           s.mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
}

// NewDemoServer builds the loopback-only listener for the
// unauthenticated demo-subject-token endpoint; the deployment publishes
// its port on loopback only.
func NewDemoServer(cfg *config.Config, jwks JWKSVerifier, signer *tokens.Signer) *http.Server {
	s := newServer(cfg, jwks, signer)
	addr := os.Getenv("DEMO_LISTEN_ADDR")
	if addr == "" {
		addr = ":8090"
	}
	return &http.Server{
		Addr:              addr,
		Handler:           s.demoMux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
}

// Handler exposes the routing for tests.
func (s *server) Handler() http.Handler { return s.mux }

// verifySubject accepts either a Keycloak user token (the OpenShift
// identity provider) or the demo minter's own token (Podman). The
// issuer claim only routes to a verifier: the chosen verifier checks the
// signature and the issuer is re-checked after verification.
func (s *server) verifySubject(token string) (tokens.Claims, error) {
	if s.subject != nil && s.cfg.SubjectTokenIssuer != "" {
		if peek, err := tokens.Parse(token); err == nil &&
			peek.String("iss") == s.cfg.SubjectTokenIssuer {
			claims, err := s.subject.Verify(token)
			if err != nil {
				return nil, err
			}
			if claims.String("iss") != s.cfg.SubjectTokenIssuer {
				return nil, errors.New("subject token issuer mismatch")
			}
			return claims, nil
		}
	}
	return s.signer.Verify(token)
}

// isUserSubject reports whether a verified token may start the gateway
// hop. The demo minter marks its tokens explicitly; a token from the
// configured IdP is a user token by construction and carries no demo
// flag.
func (s *server) isUserSubject(claims tokens.Claims) bool {
	// A token from the configured IdP is judged only by the IdP rules,
	// even if it somehow carries the demo branch flag.
	if s.cfg.SubjectTokenIssuer != "" &&
		claims.String("iss") == s.cfg.SubjectTokenIssuer {
		return claims.String("typ") == "Bearer" &&
			strings.HasPrefix(claims.String("azp"), "login-")
	}
	return claims.String("demo_token_use") == tokens.UseUserSubject
}

// groupsFor returns the departments a subject token grants. A verified
// groups claim from the IdP is authoritative; the users file is the
// Podman fallback.
func (s *server) groupsFor(claims tokens.Claims) ([]string, bool) {
	// An IdP-sourced intermediate carries its provenance explicitly: an
	// empty group list is authoritative and must not fall back to the
	// local users file.
	if claims.String("groups_source") == "idp" {
		return claims.StringSlice("groups"), true
	}
	if groups := claims.StringSlice("groups"); len(groups) > 0 {
		return groups, true
	}
	user, ok := s.byUser[claims.String("sub")]
	if !ok {
		return nil, false
	}
	return user.Groups, true
}

// DemoHandler exposes the loopback-only demo routing for tests.
func (s *server) DemoHandler() http.Handler { return s.demoMux }

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (s *server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte("ok\n"))
}

// handleJWKS publishes the access-token verification keys. Public key
// material, so it sits on the main listener with no authentication.
func (s *server) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	raw, err := s.signer.PublicJWKS()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=60")
	_, _ = w.Write(raw)
}

func (s *server) handleSubjectToken(w http.ResponseWriter, r *http.Request) {
	userID := r.URL.Query().Get("user")
	if userID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing_user"})
		return
	}
	user, ok := s.byUser[userID]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown_user"})
		return
	}
	tok, err := s.signer.Sign(tokens.Claims{
		"iss":            s.cfg.TokenIssuer,
		"sub":            user.ID,
		"aud":            []string{"openshell-gateway", "account"},
		"scope":          "openid profile email",
		"groups":         user.Groups,
		"demo_token_use": tokens.UseUserSubject,
		"iat":            now(),
		"exp":            now() + 1800,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": tok,
		"token_type":   "Bearer",
		"expires_in":   1800,
	})
}

const (
	tokenExchangeGrantType = "urn:ietf:params:oauth:grant-type:token-exchange"
	jwtSpiffeAssertType    = "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe"
	intermediateTTL        = 300
)

// handleToken implements POST /token. The subject token's signature is
// verified once, then the demo_token_use claim decides which exchange
// branch runs — user_subject for the gateway (intermediate exchange),
// intermediate for the supervisor (final exchange). Unlike the upstream
// Node demo, an unrecognized or invalid token gets a specific error
// instead of falling through to a 500.
func (s *server) handleToken(w http.ResponseWriter, r *http.Request) {
	if s.rights != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxTokenRequest)
	}
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	if s.rights != nil && s.jwks != nil {
		_, _, basic := r.BasicAuth()
		switch grant := r.Form.Get("grant_type"); {
		case grant == clientCredentialsGrantType:
			s.agentBaseToken(w, r)
			return
		case grant == tokenExchangeGrantType && basic:
			s.agentExchange(w, r)
			return
		}
	}
	if r.Form.Get("grant_type") != tokenExchangeGrantType {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
		return
	}
	if r.Form.Get("client_assertion_type") != jwtSpiffeAssertType {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_client_assertion_type"})
		return
	}
	assertion := r.Form.Get("client_assertion")
	if assertion == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing_client_assertion"})
		return
	}
	subjectToken := r.Form.Get("subject_token")
	if subjectToken == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing_subject_token"})
		return
	}
	if s.jwks == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error", "message": "jwks verifier not configured"})
		return
	}

	claims, err := s.verifySubject(subjectToken)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_subject_token"})
		return
	}
	// The client_assertion (a SPIFFE JWT-SVID) identifies the caller:
	// gateway or supervisor. Each branch then demands its own subject
	// token type, so a wrong-type token gets a specific error instead of
	// upstream's fall-through 500.
	gatewaySVID, gwErr := s.jwks.VerifySVID(assertion, s.cfg.GatewayPrefix)
	supervisorSVID, supErr := s.jwks.VerifySVID(assertion, s.cfg.SupervisorPrefix)
	switch {
	case gwErr == nil:
		if !s.isUserSubject(claims) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unsupported_token_use"})
			return
		}
		s.gatewayExchange(w, r, claims, gatewaySVID)
	case supErr == nil:
		if claims.String("demo_token_use") != tokens.UseIntermediate {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unsupported_token_use"})
			return
		}
		s.handleSupervisorExchange(w, r, claims, supervisorSVID)
	default:
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client_assertion"})
	}
}

// gatewayExchange: the gateway presents its own SVID plus a user
// subject token, and receives an intermediate token bound to one
// supervisor's SPIFFE ID.
func (s *server) gatewayExchange(w http.ResponseWriter, r *http.Request, userClaims tokens.Claims, gatewaySVID tokens.Claims) {
	audience := r.Form.Get("audience")
	if !strings.HasPrefix(audience, s.cfg.SupervisorPrefix) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_intermediate_audience", "audience": audience})
		return
	}
	inter := tokens.Claims{
		"iss":            s.cfg.TokenIssuer,
		"sub":            userClaims.String("sub"),
		"aud":            []string{audience},
		"scope":          userClaims.String("scope"),
		"azp":            gatewaySVID.String("sub"),
		"client_id":      gatewaySVID.String("sub"),
		"demo_token_use": tokens.UseIntermediate,
		"iat":            now(),
		"exp":            now() + intermediateTTL,
	}
	// Carry the verified IdP groups across the hop and record their
	// provenance: the supervisor authorizes from this claim, never from
	// local config, and an empty list is a real revocation.
	fromIDP := s.cfg.SubjectTokenIssuer != "" &&
		userClaims.String("iss") == s.cfg.SubjectTokenIssuer
	groups := userClaims.StringSlice("groups")
	if fromIDP && groups == nil {
		groups = []string{}
	}
	if fromIDP || len(groups) > 0 {
		inter["groups"] = groups
	}
	if fromIDP {
		inter["groups_source"] = "idp"
	}
	tok, err := s.signer.Sign(inter)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": tok,
		"token_type":   "Bearer",
		"expires_in":   intermediateTTL,
	})
}

type audienceKind int

const (
	audienceDepartment audienceKind = iota
	audienceAgent
	audiencePublic
)

// audienceRule is the admission rule for one audience. The kind is
// explicit so an empty scope list can never be mistaken for the
// department rule.
type audienceRule struct {
	kind   audienceKind
	scopes []string
}

// allows reports whether the minted intersection satisfies the rule.
func (r audienceRule) allows(intersection []string) bool {
	switch r.kind {
	case audiencePublic:
		return true
	case audienceAgent:
		return len(intersect(r.scopes, intersection)) > 0
	default:
		return len(intersection) > 0
	}
}

// audienceRuleFor reports whether audience is accepted and its rule.
func (s *server) audienceRuleFor(audience string) (audienceRule, bool) {
	if audience == "public" {
		return audienceRule{kind: audiencePublic}, true
	}
	if config.DepartmentAudiences[audience] {
		return audienceRule{kind: audienceDepartment}, true
	}
	scopes, ok := s.agentScopes[audience]
	if !ok {
		return audienceRule{}, false
	}
	return audienceRule{kind: audienceAgent, scopes: scopes}, true
}

const finalTTL = 300

// handleSupervisorExchange: the supervisor presents the sandbox's SVID
// plus the intermediate token, and receives a final scoped token. This
// is where v2's permission intersection is enforced: the user's
// departments (looked up server-side by sub) must intersect the
// requested scope, and the minted scope is exactly that intersection.
func (s *server) handleSupervisorExchange(w http.ResponseWriter, r *http.Request, claims tokens.Claims, supervisorSVID tokens.Claims) {
	if !claims.HasAudience(supervisorSVID.String("sub")) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "intermediate_token_audience_mismatch"})
		return
	}
	audience := r.Form.Get("audience")
	rule, supported := s.audienceRuleFor(audience)
	if !supported {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_audience", "audience": audience})
		return
	}

	groups, ok := s.groupsFor(claims)
	if !ok {
		// No IdP groups and no local user: empty intersection.
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient_department_permissions"})
		return
	}
	requested := strings.Fields(r.Form.Get("scope"))
	intersection := intersect(groups, requested)
	// The rule decides what the intersection must contain. The minted
	// scope is never narrowed beyond the intersection itself.
	if !rule.allows(intersection) {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "insufficient_department_permissions",
		})
		return
	}

	tok, err := s.signer.Sign(tokens.Claims{
		"iss":            s.cfg.TokenIssuer,
		"sub":            claims.String("sub"),
		"aud":            []string{audience, "account"},
		"scope":          strings.Join(intersection, " "),
		"azp":            supervisorSVID.String("sub"),
		"client_id":      supervisorSVID.String("sub"),
		"demo_token_use": tokens.UseFinal,
		"iat":            now(),
		"exp":            now() + finalTTL,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": tok,
		"token_type":   "Bearer",
		"expires_in":   finalTTL,
		"scope":        strings.Join(intersection, " "),
	})
}

func intersect(groups, requested []string) []string {
	set := make(map[string]bool, len(groups))
	for _, d := range groups {
		set[d] = true
	}
	var out []string
	seen := make(map[string]bool)
	for _, s := range requested {
		if set[s] && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
