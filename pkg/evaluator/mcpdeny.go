package evaluator

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/kubescape/sandbox-gateway/pkg/plugin"
)

// MCPDeniedCode is the JSON-RPC error code of a blocked MCP request. The MCP
// SDKs use -32000 and -32001 for their own errors, so it is neither.
const MCPDeniedCode = -32003

var _ plugin.MCPDenier = (*Evaluator)(nil)

type rpcError struct {
	Code    int               `json:"code"`
	Message string            `json:"message"`
	Data    map[string]string `json:"data"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Error   rpcError        `json:"error"`
}

// MCPDenyResponse is a 200 with a JSON-RPC error per call id, or a 403 with a null id when a call has none or could go unanswered.
func (*Evaluator) MCPDenyResponse(r plugin.MCPRequest, v plugin.Verdict) (int, http.Header, []byte) {
	msg := "request blocked by the sandbox policy"
	if v.Rule != "" {
		msg += " (rule " + v.Rule + ")"
	}
	e := rpcError{Code: MCPDeniedCode, Message: msg, Data: map[string]string{"rule": v.Rule, "origin": v.Origin}}
	var out []rpcResponse
	for _, c := range r.Calls {
		if c.Method != "" && c.ID != "" && json.Valid([]byte(c.ID)) {
			out = append(out, rpcResponse{JSONRPC: "2.0", ID: json.RawMessage(c.ID), Error: e})
		}
	}
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	unanswered := r.Truncated || r.Unreadable || slices.ContainsFunc(r.Calls, func(c plugin.MCPCall) bool { return c.Unreadable })
	switch {
	case len(out) == 0 || unanswered:
		return http.StatusForbidden, h, mustJSON(rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: e})
	case r.EventStream:
		var b strings.Builder
		for _, o := range out {
			b.WriteString("event: message\ndata: ")
			b.Write(mustJSON(o))
			b.WriteString("\n\n")
		}
		h.Set("Content-Type", "text/event-stream")
		return http.StatusOK, h, []byte(b.String())
	case r.Batch:
		return http.StatusOK, h, mustJSON(out)
	}
	return http.StatusOK, h, mustJSON(out[0])
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // the values marshalled here always encode
	}
	return b
}
