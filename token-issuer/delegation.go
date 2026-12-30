package main

import (
	"crypto/subtle"
	"log/slog"
	"net/http"
	"strings"

	"github.com/redhat-et/zero-trust-agents-v2/internal/tokens"
)

// This file is the mode for agents without a sandbox. A proxy (Praxis)
// presents the agent's SPIFFE token and gets a base token for the user the
// agent works for. It exchanges that for a final token of one service. The
// agent never sees these tokens.

const (
	clientCredentialsGrantType = "client_credentials"
	accessTokenType            = "urn:ietf:params:oauth:token-type:access_token"
	agentBaseTTL               = 60 // the proxy uses the base token at once
	maxTokenRequest            = 64 << 10
	maxLoggedError             = 200
)

// refuse logs the reason, but the client gets only the OAuth error code.
func refuse(w http.ResponseWriter, status int, code, reason string, attrs ...any) {
	slog.Warn("token refused", append([]any{"error", code, "reason", reason}, attrs...)...)
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="token-issuer"`)
	}
	writeJSON(w, status, map[string]string{"error": code})
}

// shorten limits an error with text from a request, so nobody can fill the log.
func shorten(err error) string {
	text := []rune(err.Error())
	if len(text) <= maxLoggedError {
		return string(text)
	}
	return string(text[:maxLoggedError]) + "..."
}

func (s *server) isProxy(r *http.Request) bool {
	id, secret, _ := r.BasicAuth()
	idOK := subtle.ConstantTimeCompare([]byte(id), []byte(s.cfg.ProxyClientID))
	secretOK := subtle.ConstantTimeCompare([]byte(secret), []byte(s.cfg.ProxyClientSecret))
	return s.cfg.ProxyClientSecret != "" && idOK&secretOK == 1
}

// agentBaseToken: an agent's SPIFFE token in, a token for the agent's user
// out. The SPIFFE token is the login, so the proxy sends no secret here. It
// needs its secret to use the base token.
func (s *server) agentBaseToken(w http.ResponseWriter, r *http.Request) {
	if r.Form.Get("client_assertion_type") != jwtSpiffeAssertType {
		refuse(w, http.StatusBadRequest, "invalid_request", "unsupported client_assertion_type")
		return
	}
	// The prefix allows every SPIFFE ID. The delegations decide by the full
	// ID, so a similar name never matches.
	svid, err := s.jwks.VerifySVID(r.Form.Get("client_assertion"), "spiffe://")
	if err != nil {
		refuse(w, http.StatusUnauthorized, "invalid_client", "SPIFFE token is not valid", "err", shorten(err))
		return
	}
	agent := svid.String("sub")
	d, ok := s.rights.current().agents[agent]
	if !ok {
		refuse(w, http.StatusForbidden, "unauthorized_client", "no delegation", "agent", agent)
		return
	}
	s.issueToAgent(w, agentBaseTTL, tokens.Claims{
		"sub":            d.User,
		"aud":            []string{s.cfg.ProxyClientID},
		"azp":            agent,
		"demo_token_use": tokens.UseAgentBase,
	})
}

// agentExchange: a base token in, a token for one service out. Its scope is
// the user's groups ∩ the agent's capabilities ∩ the requested scope. Both
// rights are looked up here, so a removed right counts at once.
func (s *server) agentExchange(w http.ResponseWriter, r *http.Request) {
	if !s.isProxy(r) {
		refuse(w, http.StatusUnauthorized, "invalid_client", "wrong login of the proxy")
		return
	}
	base, err := s.signer.Verify(r.Form.Get("subject_token"))
	if err != nil {
		refuse(w, http.StatusBadRequest, "invalid_grant", "subject token is not valid", "err", shorten(err))
		return
	}
	if base.String("demo_token_use") != tokens.UseAgentBase || !base.HasAudience(s.cfg.ProxyClientID) {
		refuse(w, http.StatusBadRequest, "invalid_grant", "not a base token for this proxy")
		return
	}

	agent, userID, audience := base.String("azp"), base.String("sub"), r.Form.Get("audience")
	attrs := []any{"agent", agent, "user", userID, "audience", audience, "requested", r.Form.Get("scope")}
	rule, ok := s.audienceRuleFor(audience)
	if !ok {
		refuse(w, http.StatusBadRequest, "invalid_target", "unknown audience", attrs...)
		return
	}
	rights := s.rights.current()
	d, ok := rights.agents[agent]
	if !ok || d.User != userID {
		refuse(w, http.StatusForbidden, "access_denied", "the delegation has changed", attrs...)
		return
	}
	user, ok := rights.users[userID]
	if !ok {
		refuse(w, http.StatusForbidden, "access_denied", "unknown user", attrs...)
		return
	}
	scopes := intersect(intersect(user.Groups, d.Capabilities), strings.Fields(r.Form.Get("scope")))
	if len(scopes) == 0 || !rule.allows(scopes) { // also for the audience "public"
		refuse(w, http.StatusForbidden, "access_denied", "no common right", attrs...)
		return
	}
	s.issueToAgent(w, finalTTL, tokens.Claims{
		"sub":            userID,
		"aud":            []string{audience},
		"scope":          strings.Join(scopes, " "),
		"azp":            agent,
		"client_id":      agent,
		"demo_token_use": tokens.UseFinal,
	})
}

// issueToAgent adds issuer and times to the claims, signs them and answers.
func (s *server) issueToAgent(w http.ResponseWriter, ttl int64, claims tokens.Claims) {
	issued := now()
	claims["iss"], claims["iat"], claims["exp"] = s.cfg.TokenIssuer, issued, issued+ttl
	tok, err := s.signer.Sign(claims)
	if err != nil {
		slog.Error("sign token", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	body := map[string]any{
		"access_token":      tok,
		"issued_token_type": accessTokenType,
		"token_type":        "Bearer",
		"expires_in":        ttl,
	}
	if scope, ok := claims["scope"]; ok {
		body["scope"] = scope
	}
	slog.Info("token issued", "use", claims["demo_token_use"], "agent", claims["azp"], "user", claims["sub"],
		"audience", claims["aud"].([]string)[0], "scope", claims.String("scope"))
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, body)
}
