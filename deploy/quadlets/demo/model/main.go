// The model of the demo: a small program and not an LLM, so the demo needs no
// API key and always does the same. It lists the documents, reads the first
// one, and answers with what the tool returned.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type message struct {
	Role    string `json:"role"`
	Content any    `json:"content"`
}

type request struct {
	Stream   bool      `json:"stream"`
	Messages []message `json:"messages"`
	Tools    []struct {
		Function struct {
			Name string `json:"name"`
		} `json:"function"`
	} `json:"tools"`
}

var documentID = regexp.MustCompile(`DOC-\d+`)

// next returns either the next tool call or the answer.
func next(q request) (tool, args, answer string) {
	var results []string
	for _, m := range q.Messages {
		switch m.Role {
		case "user":
			results = nil // only the results for the last question
		case "tool":
			results = append(results, fmt.Sprint(m.Content))
		}
	}
	names := make(map[string]string)
	for _, t := range q.Tools {
		for _, suffix := range []string{"list_documents", "read_document"} {
			if strings.HasSuffix(t.Function.Name, suffix) {
				names[suffix] = t.Function.Name
			}
		}
	}
	switch {
	case len(names) < 2:
		return "", "", "I have no tools for documents."
	case len(results) == 0:
		return names["list_documents"], "{}", ""
	case len(results) == 1:
		if id := documentID.FindString(results[0]); id != "" {
			return names["read_document"], fmt.Sprintf(`{"id":%q}`, id), ""
		}
	}
	return "", "", "The tool returned: " + results[len(results)-1]
}

func handle(w http.ResponseWriter, r *http.Request) {
	var q request
	if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	tool, args, answer := next(q)
	msg, reason := map[string]any{"role": "assistant", "content": answer}, "stop"
	if tool != "" {
		reason = "tool_calls"
		msg["tool_calls"] = []any{map[string]any{
			"index": 0, "id": fmt.Sprintf("call%d", len(q.Messages)), "type": "function",
			"function": map[string]string{"name": tool, "arguments": args},
		}}
	}
	key, object := "message", "chat.completion"
	if q.Stream {
		key, object = "delta", "chat.completion.chunk"
	}
	body, err := json.Marshal(map[string]any{
		"id": "demo", "object": object, "model": "demo", "created": time.Now().Unix(),
		"choices": []any{map[string]any{"index": 0, key: msg, "finish_reason": reason}},
		"usage":   map[string]int{"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
	})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if q.Stream {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", body)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func main() {
	srv := &http.Server{Addr: ":8080", Handler: http.HandlerFunc(handle), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
