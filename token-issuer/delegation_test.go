package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/redhat-et/zero-trust-agents-v2/internal/tokens"
)

const (
	agentPrefix = "spiffe://lean.example/agent/"
	aliceAgent  = agentPrefix + "alice-finance"
	proxySecret = "0123456789abcdef0123456789abcdef"

	testUsers = `users:
  - {id: alice, groups: [engineering, finance]}
  - {id: carol, groups: [hr]}
`
	testDelegations = `delegations:
  - {agent: 'spiffe://lean.example/agent/alice-finance', user: alice, capabilities: [finance, hr]}
  - {agent: 'spiffe://lean.example/agent/alice-hr', user: alice, capabilities: [hr]}
  - {agent: 'spiffe://lean.example/agent/carol-finance', user: carol, capabilities: [finance]}
  - {agent: 'spiffe://lean.example/agent/mallory-finance', user: mallory, capabilities: [finance]}
`
)

// delegationServer is an issuer in the mode for agents without a sandbox.
type delegationServer struct {
	*httptest.Server
	dir string // holds users.yaml and delegations.yaml
}

func (s *delegationServer) write(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newDelegationServer(t *testing.T) *delegationServer {
	t.Helper()
	s := &delegationServer{dir: t.TempDir()}
	s.write(t, "users.yaml", testUsers)
	s.write(t, "delegations.yaml", testDelegations)
	cfg := newTestConfig(t)
	cfg.UsersFile = filepath.Join(s.dir, "users.yaml")
	cfg.DelegationsFile = filepath.Join(s.dir, "delegations.yaml")
	cfg.ProxyClientID, cfg.ProxyClientSecret = "praxis", proxySecret

	// The fake SVID of an agent is "svid:" and its name.
	svids := map[string]string{"gateway-svid": gatewaySVIDSub, "supervisor-svid": supervisorSVIDID}
	for _, name := range []string{"alice-finance", "alice-hr", "carol-finance", "mallory-finance",
		"alice-finance-2", "alice-finance/x", "nobody"} {
		svids["svid:"+name] = agentPrefix + name
	}
	s.Server = httptest.NewServer(NewServer(cfg, &fakeJWKS{assertions: svids}, testIssuerSigner).Handler)
	t.Cleanup(s.Close)
	return s
}

// post sends a token request with the login of the proxy.
func (s *delegationServer) post(t *testing.T, secret string, form url.Values) (int, map[string]any, http.Header) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, s.URL+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if secret != "" {
		req.SetBasicAuth("praxis", secret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, body, resp.Header
}

func baseForm(name string) url.Values {
	return url.Values{
		"grant_type":            {"client_credentials"},
		"client_assertion_type": {jwtSpiffeAssertion},
		"client_assertion":      {"svid:" + name},
	}
}

func exchangeForm(subject, audience, scope string) url.Values {
	return url.Values{
		"grant_type":         {tokenExchangeGrant},
		"subject_token":      {subject},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"audience":           {audience},
		"scope":              {scope},
	}
}

func (s *delegationServer) base(t *testing.T, name string) string {
	t.Helper()
	status, body, _ := s.post(t, proxySecret, baseForm(name))
	if status != http.StatusOK {
		t.Fatalf("base token for %s: %d %v", name, status, body)
	}
	return body["access_token"].(string)
}

func wantError(t *testing.T, status int, body map[string]any, wantStatus int, wantCode string) {
	t.Helper()
	if status != wantStatus || body["error"] != wantCode {
		t.Errorf("got %d %v, want %d %s", status, body["error"], wantStatus, wantCode)
	}
	if body["access_token"] != nil {
		t.Error("the refusal has a token")
	}
}

func checkTimes(t *testing.T, claims tokens.Claims, ttl int64) {
	t.Helper()
	if got := claims.Int64("exp") - claims.Int64("iat"); got != ttl {
		t.Errorf("valid for %d seconds, want %d", got, ttl)
	}
	if age := time.Now().Unix() - claims.Int64("iat"); age < 0 || age > 5 {
		t.Errorf("issued %d seconds ago", age)
	}
	delete(claims, "iat")
	delete(claims, "exp")
}

func TestAgentBase_Claims(t *testing.T) {
	s := newDelegationServer(t)
	status, body, header := s.post(t, proxySecret, baseForm("alice-finance"))
	if status != http.StatusOK {
		t.Fatalf("%d %v", status, body)
	}
	claims := decodeFinal(t, body)
	checkTimes(t, claims, 60)
	want := tokens.Claims{"iss": "http://token-issuer.zt-demo.svc", "sub": "alice", "azp": aliceAgent,
		"aud": []any{"praxis"}, "demo_token_use": "agent_base"}
	if !reflect.DeepEqual(claims, want) {
		t.Errorf("claims = %v, want %v", claims, want)
	}
	if body["issued_token_type"] != "urn:ietf:params:oauth:token-type:access_token" ||
		body["token_type"] != "Bearer" || body["expires_in"] != 60.0 {
		t.Errorf("response = %v", body)
	}
	if got := header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
}

// Praxis sends no login here: the SPIFFE token is the login of the client.
func TestAgentBase_NoProxyLogin(t *testing.T) {
	s := newDelegationServer(t)
	status, body, _ := s.post(t, "", baseForm("alice-finance"))
	if status != http.StatusOK {
		t.Fatalf("%d %v", status, body)
	}
	// Without the login of the proxy, the base token is useless.
	for _, secret := range []string{"", "wrong"} {
		status, exchanged, _ := s.post(t, secret, exchangeForm(body["access_token"].(string), "finance", "finance"))
		if status != http.StatusUnauthorized && status != http.StatusBadRequest || exchanged["access_token"] != nil {
			t.Errorf("secret %q: got %d %v", secret, status, exchanged["error"])
		}
	}
}

func TestAgentBase_Refused(t *testing.T) {
	s := newDelegationServer(t)
	wrongType := baseForm("alice-finance")
	wrongType.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	tests := []struct {
		name, secret string
		form         url.Values
		status       int
		code         string
	}{
		{"bad SVID", proxySecret, baseForm("forged"), 401, "invalid_client"},
		{"no delegation", proxySecret, baseForm("nobody"), 403, "unauthorized_client"},
		{"longer name", proxySecret, baseForm("alice-finance-2"), 403, "unauthorized_client"},
		{"path below the agent", proxySecret, baseForm("alice-finance/x"), 403, "unauthorized_client"},
		{"wrong assertion type", proxySecret, wrongType, 400, "invalid_request"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, body, _ := s.post(t, tt.secret, tt.form)
			wantError(t, status, body, tt.status, tt.code)
		})
	}
}

func TestAgentBase_OffByDefault(t *testing.T) {
	ts := newExchangeServer(t, &fakeJWKS{assertions: map[string]string{"svid:alice-finance": aliceAgent}})
	status, body := postToken(t, ts, baseForm("alice-finance"))
	wantError(t, status, body, http.StatusBadRequest, "unsupported_grant_type")
}

func TestAgentExchange_Claims(t *testing.T) {
	s := newDelegationServer(t)
	status, body, header := s.post(t, proxySecret, exchangeForm(s.base(t, "alice-finance"), "finance", "finance"))
	if status != http.StatusOK {
		t.Fatalf("%d %v", status, body)
	}
	claims := decodeFinal(t, body)
	checkTimes(t, claims, 300)
	want := tokens.Claims{"iss": "http://token-issuer.zt-demo.svc", "sub": "alice", "azp": aliceAgent,
		"client_id": aliceAgent, "aud": []any{"finance"}, "scope": "finance", "demo_token_use": "final"}
	if !reflect.DeepEqual(claims, want) {
		t.Errorf("claims = %v, want %v", claims, want)
	}
	if body["issued_token_type"] != "urn:ietf:params:oauth:token-type:access_token" || body["scope"] != "finance" ||
		header.Get("Cache-Control") != "no-store" {
		t.Errorf("response = %v", body)
	}
}

func TestAgentExchange_Intersection(t *testing.T) {
	s := newDelegationServer(t)
	tests := []struct{ agent, audience, requested, want string }{
		{"alice-finance", "finance", "finance", "finance"},
		{"alice-finance", "finance", "finance engineering", "finance"}, // the agent may not
		{"alice-finance", "finance", "finance hr", "finance"},          // Alice may not
		{"alice-finance", "engineering", "engineering", ""},
		{"alice-finance", "finance", "", ""},
		{"alice-hr", "hr", "hr", ""},
		{"alice-hr", "finance", "finance", ""},
		{"carol-finance", "finance", "finance", ""},
		{"mallory-finance", "finance", "finance", ""}, // not in the users file
		{"alice-finance", "hr-analyst", "finance", ""},
		{"alice-finance", "public", "finance", "finance"},
		{"carol-finance", "public", "finance", ""},
		{"carol-finance", "public", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.agent+" "+tt.audience+" "+tt.requested, func(t *testing.T) {
			status, body, _ := s.post(t, proxySecret, exchangeForm(s.base(t, tt.agent), tt.audience, tt.requested))
			if tt.want == "" {
				wantError(t, status, body, http.StatusForbidden, "access_denied")
				return
			}
			if status != http.StatusOK || decodeFinal(t, body).String("scope") != tt.want {
				t.Errorf("got %d %v, want scope %q", status, body, tt.want)
			}
		})
	}
}

func sign(t *testing.T, claims tokens.Claims) string {
	t.Helper()
	tok, err := testIssuerSigner.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestAgentExchange_Refused(t *testing.T) {
	s := newDelegationServer(t)
	base := s.base(t, "alice-finance")
	expired := sign(t, tokens.Claims{"sub": "alice", "azp": aliceAgent, "aud": []string{"praxis"},
		"demo_token_use": "agent_base", "exp": time.Now().Unix() - 1})
	otherProxy := sign(t, tokens.Claims{"sub": "alice", "azp": aliceAgent, "aud": []string{"other"},
		"demo_token_use": "agent_base", "exp": time.Now().Unix() + 60})
	otherUser := sign(t, tokens.Claims{"sub": "carol", "azp": aliceAgent, "aud": []string{"praxis"},
		"demo_token_use": "agent_base", "exp": time.Now().Unix() + 60})
	tests := []struct {
		name, secret string
		form         url.Values
		status       int
		code         string
	}{
		{"wrong secret", proxySecret + "x", exchangeForm(base, "finance", "finance"), 401, "invalid_client"},
		{"unknown service", proxySecret, exchangeForm(base, "payroll", "finance"), 400, "invalid_target"},
		{"no service", proxySecret, exchangeForm(base, "", "finance"), 400, "invalid_target"},
		{"no token", proxySecret, exchangeForm("", "finance", "finance"), 400, "invalid_grant"},
		{"expired", proxySecret, exchangeForm(expired, "finance", "finance"), 400, "invalid_grant"},
		{"token for another proxy", proxySecret, exchangeForm(otherProxy, "finance", "finance"), 400, "invalid_grant"},
		{"user of the agent changed", proxySecret, exchangeForm(otherUser, "hr", "hr"), 403, "access_denied"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, body, _ := s.post(t, tt.secret, tt.form)
			wantError(t, status, body, tt.status, tt.code)
		})
	}
}

// A token of one step must not work in another one, in both modes.
func TestTokenUse_NoMixing(t *testing.T) {
	s := newDelegationServer(t)
	base := s.base(t, "alice-finance")
	_, body, _ := s.post(t, proxySecret, exchangeForm(base, "finance", "finance"))
	for name, tok := range map[string]string{
		"user":         subjectToken(t, "alice"),
		"intermediate": intermediateToken(t, "alice", supervisorSVIDID),
		"final":        body["access_token"].(string),
		// These differ from a base token only in demo_token_use.
		"final for the proxy": sign(t, tokens.Claims{"sub": "alice", "azp": aliceAgent, "aud": []string{"praxis"},
			"demo_token_use": tokens.UseFinal, "exp": time.Now().Unix() + 60}),
		"user token for the proxy": sign(t, tokens.Claims{"sub": "alice", "azp": aliceAgent, "aud": []string{"praxis"},
			"demo_token_use": tokens.UseUserSubject, "exp": time.Now().Unix() + 60}),
	} {
		t.Run(name+" token here", func(t *testing.T) {
			status, body, _ := s.post(t, proxySecret, exchangeForm(tok, "finance", "finance"))
			wantError(t, status, body, http.StatusBadRequest, "invalid_grant")
		})
	}

	supervisor := supervisorForm(base, "finance", "finance")
	status, body2 := postToken(t, s.Server, supervisor)
	wantError(t, status, body2, http.StatusUnauthorized, "unsupported_token_use")
	gateway := supervisorForm(base, supervisorSVIDID, "finance")
	gateway.Set("client_assertion", "gateway-svid")
	status, body2 = postToken(t, s.Server, gateway)
	wantError(t, status, body2, http.StatusUnauthorized, "unsupported_token_use")
}

// The OpenShell exchange must also work next to the new mode.
func TestDelegationMode_KeepsSupervisorExchange(t *testing.T) {
	s := newDelegationServer(t)
	status, body := postToken(t, s.Server, finalForm(t, "alice", "finance", "finance"))
	if status != http.StatusOK || decodeFinal(t, body).String("scope") != "finance" {
		t.Errorf("got %d %v", status, body)
	}
}

func TestAgentExchange_LogHasNoSecrets(t *testing.T) {
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(old)

	s := newDelegationServer(t)
	base := s.base(t, "alice-finance")
	s.post(t, proxySecret, exchangeForm(base, "finance", "finance"))
	s.post(t, proxySecret, exchangeForm(base, "hr", "hr"))
	s.post(t, proxySecret+"x", exchangeForm(base, "finance", "finance"))
	s.Close()
	for _, want := range []string{"agent=" + aliceAgent, "user=alice", "audience=finance", "scope=finance", "access_denied", "invalid_client"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("no %q in the log:\n%s", want, log.String())
		}
	}
	for _, secret := range []string{"eyJ", proxySecret, "svid:"} {
		if strings.Contains(log.String(), secret) {
			t.Errorf("%q is in the log", secret)
		}
	}
}

func TestAgentExchange_WrongClientID(t *testing.T) {
	s := newDelegationServer(t)
	form := exchangeForm(s.base(t, "alice-finance"), "finance", "finance")
	req, err := http.NewRequest(http.MethodPost, s.URL+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("other", proxySecret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status %d, want 401", resp.StatusCode)
	}
}

// Requests without a login must not fill the log.
func TestAgentBase_LargeRequest(t *testing.T) {
	s := newDelegationServer(t)
	form := baseForm("alice-finance")
	form.Set("client_assertion", strings.Repeat("x", 1<<20))
	status, body, _ := s.post(t, "", form)
	wantError(t, status, body, http.StatusBadRequest, "invalid_request")
}

func TestShorten(t *testing.T) {
	if got := shorten(errors.New(strings.Repeat("ä", 1000))); len(got) > 410 || !strings.HasSuffix(got, "...") {
		t.Errorf("%d bytes: %s", len(got), got)
	}
	if got := shorten(errors.New("short")); got != "short" {
		t.Errorf("got %q", got)
	}
}
