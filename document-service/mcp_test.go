package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type withToken string

func (token withToken) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(token))
	return http.DefaultTransport.RoundTrip(r)
}

func mcpSession(t *testing.T, department, token string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	session, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint: newDocServer(t, department).URL + "/mcp", HTTPClient: &http.Client{Transport: withToken(token)},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func callTool(t *testing.T, session *mcp.ClientSession, name string, args map[string]any) (string, bool) {
	t.Helper()
	result, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var text strings.Builder
	for _, c := range result.Content {
		if part, ok := c.(*mcp.TextContent); ok {
			text.WriteString(part.Text)
		}
	}
	return text.String(), result.IsError
}

func TestMCP_ListOnlyAllowed(t *testing.T) {
	// The finance service also has DOC-006, for admin or finance.
	allowed := mcpSession(t, "finance", finalToken(t, "alice", "finance", "finance"))
	text, isError := callTool(t, allowed, "list_documents", nil)
	if isError || !strings.Contains(text, "DOC-002") || !strings.Contains(text, "Q4 Financial Report") {
		t.Errorf("got %s", text)
	}
	other := mcpSession(t, "finance", finalToken(t, "alice", "finance", "engineering"))
	text, isError = callTool(t, other, "list_documents", nil)
	if isError || strings.Contains(text, "DOC-002") || !strings.Contains(text, "DOC-005") {
		t.Errorf("without the scope finance, got %s", text)
	}
}

func TestMCP_Read(t *testing.T) {
	session := mcpSession(t, "finance", finalToken(t, "alice", "finance", "finance"))
	text, isError := callTool(t, session, "read_document", map[string]any{"id": "DOC-002"})
	if isError || !strings.Contains(text, "Total Revenue: $12.5M") {
		t.Errorf("got %s", text)
	}
}

// A refusal is an error of the tool. With 401 or 403, the client would end the
// session, and the agent would lose all tools.
func TestMCP_ReadRefused(t *testing.T) {
	session := mcpSession(t, "finance", finalToken(t, "alice", "finance", "engineering"))
	for id, want := range map[string]string{"DOC-002": "insufficient_scope", "DOC-999": "not_found"} {
		text, isError := callTool(t, session, "read_document", map[string]any{"id": id})
		if !isError || !strings.Contains(text, want) || strings.Contains(text, "Revenue") {
			t.Errorf("%s: error=%v, got %s, want %s", id, isError, text, want)
		}
	}
	if text, isError := callTool(t, session, "read_document", map[string]any{"id": "DOC-005"}); isError {
		t.Errorf("the session ended after a refusal: %s", text)
	}
}

func TestMCP_BadToken(t *testing.T) {
	url := newDocServer(t, "finance").URL + "/mcp"
	const initialize = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`
	const list = `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
	tests := []struct {
		name, token, body string
		status            int
		code              string
	}{
		{"no token", "", initialize, http.StatusUnauthorized, "missing_token"},
		{"no token, without a session", "", list, http.StatusUnauthorized, "missing_token"},
		{"not a token", "x.y.z", initialize, http.StatusUnauthorized, "invalid_token"},
		{"token for another service", finalToken(t, "alice", "hr", "finance"), initialize, http.StatusForbidden, "invalid_audience"},
	}
	for _, tt := range tests {
		req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(tt.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if tt.token != "" {
			req.Header.Set("Authorization", "Bearer "+tt.token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != tt.status || !strings.Contains(string(body), tt.code) {
			t.Errorf("%s: got %d %s, want %d %s", tt.name, resp.StatusCode, body, tt.status, tt.code)
		}
	}
}
