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

// MCPDenyResponse answers each request call with a JSON-RPC error carrying its
// id, status 200, so the client raises it against the call and does not retry.
// With no id to answer, or a call that may be unanswered (a cut batch, a call
// not read in full), it is 403 with one error whose id is null.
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
	unanswered := r.Truncated || slices.ContainsFunc(r.Calls, func(c plugin.MCPCall) bool { return c.Unreadable })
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
