package main

import (
	"context"
	"errors"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/redhat-et/zero-trust-agents-v2/internal/tokens"
)

type claimsKey struct{}

type listInput struct{}

type readInput struct {
	ID string `json:"id" jsonschema:"ID of the document, for example DOC-001"`
}

type documentInfo struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Sensitivity string `json:"sensitivity"`
}

type listOutput struct {
	Documents []documentInfo `json:"documents"`
}

type readOutput struct {
	documentInfo
	Content string `json:"content"`
}

// mcpHandler offers the documents as MCP tools. It keeps no sessions: each
// request needs a token, and the tools use the rights of that token.
func (s *docServer) mcpHandler() http.Handler {
	handler := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		claims, _ := r.Context().Value(claimsKey{}).(tokens.Claims)
		return s.mcpServer(claims)
	}, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, errCode := s.authenticate(r)
		if errCode != "" {
			writeJSON(w, statusFor(errCode), map[string]string{"error": errCode})
			return
		}
		handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), claimsKey{}, claims)))
	})
}

// mcpServer has the tools for the caller with these claims. A refusal is an
// error of the tool: after 401 or 403, clients end the whole session.
func (s *docServer) mcpServer(claims tokens.Claims) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "documents-" + s.department, Version: "1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "list_documents",
		Description: "List the documents of the department " + s.department + " that you may read.",
	}, func(context.Context, *mcp.CallToolRequest, listInput) (*mcp.CallToolResult, listOutput, error) {
		out := listOutput{Documents: []documentInfo{}}
		for _, d := range s.docs {
			if s.hasScope(claims, requiredDepartments(d)) {
				out.Documents = append(out.Documents, documentInfo{d.ID, d.Title, d.Sensitivity})
			}
		}
		return nil, out, nil
	})
	mcp.AddTool(server, &mcp.Tool{
		Name:        "read_document",
		Description: "Read one document. Get the ID from list_documents.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in readInput) (*mcp.CallToolResult, readOutput, error) {
		d, ok := s.byID[in.ID]
		if !ok {
			return nil, readOutput{}, errors.New("not_found")
		}
		if !s.hasScope(claims, requiredDepartments(d)) {
			return nil, readOutput{}, errors.New("insufficient_scope")
		}
		return nil, readOutput{documentInfo{d.ID, d.Title, d.Sensitivity}, d.Content}, nil
	})
	return server
}
