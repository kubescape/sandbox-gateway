package main

// A small MCP server on streamable HTTP at /mcp, for the MCP job. It answers
// server/discover as a server on an older revision does, so clients fall back
// to initialize, and answers tools/call on an event stream. Each POST is
// logged with its method, so run.sh can count what reached the server.

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
)

func mcpHandler(log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodDelete:
			return
		case http.MethodPost:
		default:
			w.WriteHeader(http.StatusMethodNotAllowed) // no standalone event stream
			return
		}
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				ProtocolVersion string `json:"protocolVersion"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		log.Info("mcp request", "host", r.Host, "method", msg.Method)
		if len(msg.ID) == 0 { // a notification or a response
			w.WriteHeader(http.StatusAccepted)
			return
		}
		reply := func(field string, v any) {
			b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": msg.ID, field: v})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(b)
		}
		switch msg.Method {
		case "server/discover":
			reply("error", map[string]any{"code": -32601, "message": "method not found"})
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "it-session")
			reply("result", map[string]any{"protocolVersion": msg.Params.ProtocolVersion,
				"capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "it-mcp", "version": "1"}})
		case "tools/list":
			reply("result", map[string]any{"tools": []any{map[string]any{"name": "echo", "inputSchema": map[string]any{"type": "object"}}}})
		case "tools/call":
			b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": msg.ID,
				"result": map[string]any{"content": []any{map[string]any{"type": "text", "text": "echo from " + r.Host}}}})
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", b)
		default:
			reply("result", map[string]any{})
		}
	}
}
