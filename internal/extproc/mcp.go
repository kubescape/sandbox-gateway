package extproc

import (
	"net/http"
	"strings"

	"github.com/kubescape/sandbox-gateway/internal/sse"
	"github.com/kubescape/sandbox-gateway/pkg/jsonrpc"
	"github.com/kubescape/sandbox-gateway/pkg/plugin"
)

// maxMCPServerRequests caps the server-sent methods a record lists.
const maxMCPServerRequests = 16

// MCPRecord is what the record keeps of an MCP transaction.
type MCPRecord struct {
	ProtocolVersion  string   `json:"protocol_version,omitempty"`
	Methods          []string `json:"methods,omitempty"`
	Tools            []string `json:"tools,omitempty"`
	Batch            bool     `json:"batch,omitempty"`
	Truncated        bool     `json:"truncated,omitempty"`
	Unreadable       bool     `json:"unreadable,omitempty"`
	ResponseMessages int      `json:"response_messages,omitempty"` // JSON-RPC messages in an event-stream response
	ServerRequests   []string `json:"server_requests,omitempty"`   // methods of the requests among them
}

// mcpState follows one transaction's MCP headers, its JSON-RPC body as it streams, and its event-stream response.
type mcpState struct {
	version    string
	hasSession bool
	methods    []string // the non-empty Mcp-Method headers
	streamable bool     // a POST that accepts both JSON and an event stream, as MCP clients send
	sseOnly    bool     // the client accepts an event stream and not JSON
	encoded    bool     // the body has a content encoding or charset the scanner cannot read
	sawBody    bool
	body       jsonrpc.Scanner
	fixed      bool               // the class is fixed: req is the request's class from then on
	req        *plugin.MCPRequest // what Evaluate and block got: nil for a model request or before Classify returns
	rec        *MCPRecord
	recDone    bool // rec is final, nil included
}

func (m *mcpState) headersSeen(method string, h http.Header) {
	m.version, m.hasSession = h.Get("Mcp-Protocol-Version"), h.Get("Mcp-Session-Id") != ""
	for _, v := range h.Values("Mcp-Method") {
		if v != "" {
			m.methods = append(m.methods, v)
		}
	}
	jsonType, sse := accepts(h, "application/json"), accepts(h, "text/event-stream")
	m.streamable = method == http.MethodPost && jsonType && sse
	m.sseOnly = sse && !jsonType && !accepts(h, "application/*") && !accepts(h, "*/*")
	m.encoded = encodedBody(h)
}

// accepts reports whether an Accept header lists the media type.
func accepts(h http.Header, mediaType string) bool {
	for _, v := range h.Values("Accept") {
		for r := range strings.SplitSeq(v, ",") {
			t, _, _ := strings.Cut(r, ";")
			if strings.EqualFold(strings.TrimSpace(t), mediaType) {
				return true
			}
		}
	}
	return false
}

// write feeds a request body chunk to the scanner.
func (m *mcpState) write(chunk []byte) {
	m.sawBody = m.sawBody || len(chunk) > 0
	_, _ = m.body.Write(chunk)
}

// request is the request as the evaluator sees it, nil without MCP headers or a JSON-RPC body; unsent: the route did not send the body.
func (m *mcpState) request(unsent bool) *plugin.MCPRequest {
	msg := m.body.Message()
	rpc := msg.IsJSONRPC()
	if m.version == "" && !m.hasSession && len(m.methods) == 0 && !m.streamable && !rpc {
		return nil
	}
	r := &plugin.MCPRequest{ProtocolVersion: m.version, HasSession: m.hasSession, EventStream: m.sseOnly}
	if rpc {
		r.Batch, r.Truncated = msg.Batch, msg.Truncated
		r.Calls = make([]plugin.MCPCall, 0, len(msg.Calls))
		for _, c := range msg.Calls {
			r.Calls = append(r.Calls, plugin.MCPCall{Method: c.Method, ID: c.ID, Tool: c.Name, Unreadable: c.Unreadable})
			r.Unreadable = r.Unreadable || c.Unreadable
		}
	}
	// A body not read in full, or a method header it contradicts, hides what the server will run.
	if unsent || (m.sawBody && (m.encoded || !msg.Complete || msg.Trailing || !rpc)) {
		r.Unreadable = true
	}
	for _, want := range m.methods {
		if !methodsAre(r.Calls, want) {
			r.Unreadable = true
		}
	}
	return r
}

// classify fixes the request's class once Classify has run: a request that carries a model is not MCP.
func (m *mcpState) classify(hasModel, unsent bool) *plugin.MCPRequest {
	m.fixed, m.req = true, nil
	if !hasModel {
		m.req = m.request(unsent)
	}
	return m.req
}

// fix fixes the class as it stands, not MCP when Classify never returned, so the deny and the record agree.
func (m *mcpState) fix() {
	m.fixed = true
}

// methodsAre reports whether calls hold a method and every method is want.
func methodsAre(calls []plugin.MCPCall, want string) bool {
	n := 0
	for _, c := range calls {
		if c.Method == "" {
			continue
		}
		if c.Method != want {
			return false
		}
		n++
	}
	return n > 0
}

// record returns the record's MCP part, built on the first call; nil for a transaction that is not MCP.
func (m *mcpState) record() *MCPRecord {
	if m.recDone {
		return m.rec
	}
	m.recDone = true
	r := m.req
	if !m.fixed {
		r = m.request(false)
	}
	if r == nil {
		return nil
	}
	m.rec = &MCPRecord{ProtocolVersion: r.ProtocolVersion, Batch: r.Batch, Truncated: r.Truncated, Unreadable: r.Unreadable}
	for _, c := range r.Calls {
		if c.Method != "" {
			m.rec.Methods = append(m.rec.Methods, c.Method)
		}
		if c.Tool != "" {
			m.rec.Tools = append(m.rec.Tools, c.Tool)
		}
	}
	return m.rec
}

// event reads one event of the response stream as a JSON-RPC message.
func (m *mcpState) event(ev sse.Event) {
	rec := m.record()
	if rec == nil {
		return
	}
	msg := jsonrpc.Parse([]byte(ev.Data))
	if !msg.IsJSONRPC() {
		return
	}
	for _, c := range msg.Calls {
		rec.ResponseMessages++
		if c.Method != "" && c.ID != "" && len(rec.ServerRequests) < maxMCPServerRequests {
			rec.ServerRequests = append(rec.ServerRequests, c.Method)
		}
	}
}

// gatewayAttrs adds the MCP part of a record to its gateway attributes.
func (r *MCPRecord) gatewayAttrs(g map[string]any, server string) {
	if r == nil {
		return
	}
	g["mcp_server"] = server
	for k, v := range map[string]string{
		"mcp_method": strings.Join(r.Methods, ","), "mcp_tool": strings.Join(r.Tools, ","),
		"mcp_protocol_version": r.ProtocolVersion, "mcp_server_requests": strings.Join(r.ServerRequests, ","),
	} {
		if v != "" {
			g[k] = v
		}
	}
	if r.Batch {
		g["mcp_batch"] = true
	}
	if r.Truncated {
		g["mcp_truncated"] = true
	}
	if r.Unreadable {
		g["mcp_unreadable"] = true
	}
	if r.ResponseMessages > 0 {
		g["mcp_response_messages"] = r.ResponseMessages
	}
}
