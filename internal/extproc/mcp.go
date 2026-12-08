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
	ProtocolVersion string   `json:"protocol_version,omitempty"`
	Methods         []string `json:"methods,omitempty"`
	Tools           []string `json:"tools,omitempty"`
	Batch           bool     `json:"batch,omitempty"`
	Truncated       bool     `json:"truncated,omitempty"`
	// ResponseMessages counts the JSON-RPC messages in an event-stream
	// response; ServerRequests lists the methods of the requests among them.
	ResponseMessages int      `json:"response_messages,omitempty"`
	ServerRequests   []string `json:"server_requests,omitempty"`
}

// mcpState follows one transaction's MCP shape: its headers, the JSON-RPC
// body read as it streams, and the messages of an event-stream response.
type mcpState struct {
	version    string
	hasSession bool
	method     string // the Mcp-Method header
	encoded    bool   // the request body has a Content-Encoding the scanner cannot read
	sawBody    bool
	body       jsonrpc.Scanner
	classified bool               // classify has run; req is the request's class from then on
	req        *plugin.MCPRequest // what Evaluate got: nil for a model request
	rec        *MCPRecord
	recDone    bool // rec is final, nil included
}

func (m *mcpState) headersSeen(h map[string]string) {
	m.version, m.hasSession, m.method = h["mcp-protocol-version"], h["mcp-session-id"] != "", h["mcp-method"]
	m.encoded = encodedBody(http.Header{"Content-Encoding": {h["content-encoding"]}})
}

// write feeds a request body chunk to the scanner.
func (m *mcpState) write(chunk []byte) {
	m.sawBody = m.sawBody || len(chunk) > 0
	_, _ = m.body.Write(chunk)
}

// request is the request as the evaluator sees it, nil when it is not in
// MCP's shape: no MCP header and no JSON-RPC 2.0 body. unsent: the route did not send the body.
func (m *mcpState) request(unsent bool) *plugin.MCPRequest {
	msg := m.body.Message()
	rpc := msg.IsJSONRPC()
	if m.version == "" && !m.hasSession && m.method == "" && !rpc {
		return nil
	}
	r := &plugin.MCPRequest{ProtocolVersion: m.version, HasSession: m.hasSession}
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
	if m.method != "" && !methodsAre(r.Calls, m.method) {
		r.Unreadable = true
	}
	return r
}

// classify fixes the request's class once Classify has run: a request that carries a model is not MCP.
func (m *mcpState) classify(hasModel, unsent bool) *plugin.MCPRequest {
	m.classified, m.req = true, nil
	if !hasModel {
		m.req = m.request(unsent)
	}
	return m.req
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

// record returns the record's MCP part, creating it from the request on the
// first call; nil for a transaction that is not MCP.
func (m *mcpState) record() *MCPRecord {
	if m.recDone {
		return m.rec
	}
	m.recDone = true
	r := m.req
	if !m.classified {
		r = m.request(false)
	}
	if r == nil {
		return nil
	}
	m.rec = &MCPRecord{ProtocolVersion: r.ProtocolVersion, Batch: r.Batch, Truncated: r.Truncated}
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
	if r.ResponseMessages > 0 {
		g["mcp_response_messages"] = r.ResponseMessages
	}
}
