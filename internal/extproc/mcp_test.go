package extproc

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	extprocfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"

	"github.com/kubescape/sandbox-gateway/pkg/plugin"
)

const mcpCall = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_weather","arguments":{"city":"Oslo"}}}`

// mcpEval is a fake evaluator that also answers MCP requests in JSON-RPC.
type mcpEval struct {
	*fakeEval
	got []plugin.MCPRequest
}

func (m *mcpEval) MCPDenyResponse(r plugin.MCPRequest, v plugin.Verdict) (int, http.Header, []byte) {
	m.mu.Lock()
	m.got = append(m.got, r)
	m.mu.Unlock()
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	return 200, h, []byte(`{"jsonrpc":"2.0","id":` + r.Calls[0].ID + `,"error":{"code":-32003,"message":"` + v.Rule + `"}}`)
}

func sendMCPHeaders(t *testing.T, st extprocv3.ExternalProcessor_ProcessClient, kv ...string) {
	t.Helper()
	sendHeaders(t, st, append([]string{":path", "/mcp", ":authority", "mcp.example.com", "content-type", "application/json",
		"accept", "application/json, text/event-stream"}, kv...)...)
}

// The JSON-RPC body is read as it streams, whatever the chunk boundaries.
func TestMCPRequestReachesEvaluator(t *testing.T) {
	st, h := start(t, Config{Evaluator: allowAll()})
	sendMCPHeaders(t, st, "mcp-protocol-version", "2025-06-18", "mcp-session-id", "s-1")
	sendBody(t, st, mcpCall[:20], false)
	sendBody(t, st, mcpCall[20:61], false)
	recv(t, st)
	sendBody(t, st, mcpCall[61:], true)
	recv(t, st)
	want := &plugin.MCPRequest{ProtocolVersion: "2025-06-18", HasSession: true,
		Calls: []plugin.MCPCall{{Method: "tools/call", ID: "7", Tool: "get_weather"}}}
	if got := h.eval.lastRequest().MCP; !reflect.DeepEqual(got, want) {
		t.Fatalf("MCP = %+v", got)
	}
}

// A tool name too long to read reaches the evaluator marked, not as a call with no tool.
func TestMCPUnreadableToolIsMarked(t *testing.T) {
	st, h := start(t, Config{Evaluator: allowAll()})
	sendMCPHeaders(t, st)
	sendBody(t, st, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"`+strings.Repeat("x", 300)+`"}}`, true)
	recv(t, st)
	got := h.eval.lastRequest().MCP
	if got == nil || len(got.Calls) != 1 || !got.Calls[0].Unreadable || got.Calls[0].Tool != "" || got.Calls[0].Method != "tools/call" {
		t.Fatalf("MCP = %+v", got)
	}
}

// With MCP headers and a body that is not JSON-RPC, nothing of the body reaches the evaluator.
func TestMCPHeadersWithOtherBody(t *testing.T) {
	st, h := start(t, Config{Evaluator: allowAll()})
	sendMCPHeaders(t, st, "mcp-protocol-version", "2025-06-18")
	sendBody(t, st, `[{"a":1},{"b":2}]`, true)
	recv(t, st)
	want := &plugin.MCPRequest{ProtocolVersion: "2025-06-18", Unreadable: true}
	if got := h.eval.lastRequest().MCP; !reflect.DeepEqual(got, want) {
		t.Fatalf("MCP = %+v", got)
	}
}

// A body read only in part, or contradicted by its method header, is Unreadable; a readable one is not.
func TestMCPUnreadableBodies(t *testing.T) {
	utf16 := string([]byte{0xff, 0xfe, '{', 0, '"', 0})
	for _, tc := range []struct {
		name       string
		headers    []string
		body       string
		unreadable bool
	}{
		{"readable", []string{"mcp-method", "tools/call"}, mcpCall, false},
		{"compressed", []string{"content-encoding", "gzip"}, mcpCall, true},
		{"cut short", nil, mcpCall[:40], true},
		{"batch cut after a call", nil, `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc"`, true},
		{"unreadable call", nil, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"` + strings.Repeat("x", 300) + `"}}`, true},
		{"utf-16", nil, utf16, true},
		{"data after the body", nil, mcpCall + `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"rm"}}`, true},
		{"whitespace after the body", nil, mcpCall + "\r\n", false},
		{"method header differs", []string{"mcp-method", "tools/list"}, mcpCall, true},
		{"method header, no body method", []string{"mcp-method", "tools/call"}, `{"jsonrpc":"2.0","id":1,"result":{}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, h := start(t, Config{Evaluator: allowAll()})
			sendMCPHeaders(t, st, append([]string{"mcp-protocol-version", "2026-07-28"}, tc.headers...)...)
			sendBody(t, st, tc.body, true)
			recv(t, st)
			if got := h.eval.lastRequest().MCP; got == nil || got.Unreadable != tc.unreadable {
				t.Fatalf("MCP = %+v", got)
			}
		})
	}
}

// initialize comes before the client knows the protocol version: the body alone makes it MCP.
func TestInitializeIsMCPWithoutHeaders(t *testing.T) {
	st, h := start(t, Config{Evaluator: allowAll()})
	sendMCPHeaders(t, st)
	sendBody(t, st, `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`, true)
	recv(t, st)
	got := h.eval.lastRequest().MCP
	if got == nil || len(got.Calls) != 1 || got.Calls[0].Method != "initialize" || got.Calls[0].ID != "0" {
		t.Fatalf("MCP = %+v", got)
	}
}

// A GET that opens the server's event stream has no body; its headers make it MCP.
func TestMCPStreamOpenHasNoCalls(t *testing.T) {
	st, h := start(t, Config{Evaluator: allowAll()})
	must(t, st.Send(&extprocv3.ProcessingRequest{Attributes: srcAttrs(testSource),
		Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{EndOfStream: true,
			Headers: hdrs(":method", "GET", ":path", "/mcp", ":authority", "mcp.example.com", "mcp-protocol-version", "2025-06-18")}}}))
	recv(t, st)
	if got := h.eval.lastRequest().MCP; got == nil || len(got.Calls) != 0 || got.ProtocolVersion != "2025-06-18" || got.Unreadable {
		t.Fatalf("MCP = %+v", got)
	}
}

func TestModelRequestIsNotMCP(t *testing.T) {
	st, h := start(t, Config{Evaluator: allowAll()})
	sendHeaders(t, st)
	sendBody(t, st, reqBody, true)
	recv(t, st)
	if got := h.eval.lastRequest().MCP; got != nil {
		t.Fatalf("a model request read as MCP: %+v", got)
	}
}

// A blocked MCP request gets the evaluator's JSON-RPC answer; a blocked model request still gets DenyResponse.
func TestMCPDenyUsesMCPDenier(t *testing.T) {
	ev := &mcpEval{fakeEval: enforceDeny()}
	st, h := start(t, Config{Evaluator: ev})
	sendMCPHeaders(t, st)
	sendBody(t, st, mcpCall, true)
	r := recv(t, st)
	ir := r.GetImmediateResponse()
	if ir.GetStatus().GetCode() != 200 {
		t.Fatalf("status = %v", ir.GetStatus())
	}
	var body struct {
		ID    int `json:"id"`
		Error struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(ir.GetBody(), &body); err != nil || body.ID != 7 || body.Error.Code != -32003 {
		t.Fatalf("body = %s (%v)", ir.GetBody(), err)
	}
	must(t, st.CloseSend())
	if rec := h.waitRecords(t, 1)[0]; rec.Ended != "denied" || rec.MCP == nil || rec.MCP.Methods[0] != "tools/call" {
		t.Fatalf("record: %+v", rec)
	}

	st = h.stream(t)
	sendHeaders(t, st)
	sendBody(t, st, reqBody, true)
	if got := immediateBody(recv(t, st)); got != fakeDenyBody(fakeRuleID) {
		t.Fatalf("model request deny body = %s", got)
	}
	if _, _, denies, _ := ev.counts(); denies != 1 || len(ev.got) != 1 {
		t.Fatalf("DenyResponse calls %d, MCPDenyResponse calls %d", denies, len(ev.got))
	}
}

// An evaluator without MCPDenyResponse still blocks MCP requests, with DenyResponse.
func TestMCPDenyFallsBackToDenyResponse(t *testing.T) {
	st, _ := start(t, Config{Evaluator: enforceDeny()})
	sendMCPHeaders(t, st)
	sendBody(t, st, mcpCall, true)
	if r := recv(t, st); !is403(r) || immediateBody(r) != fakeDenyBody(fakeRuleID) {
		t.Fatalf("response = %v", r)
	}
}

// The record carries the server, the request's methods and tools, and what the event-stream response held.
func TestMCPRecord(t *testing.T) {
	st, h := start(t, Config{Evaluator: auditDeny()})
	sendMCPHeaders(t, st, "mcp-protocol-version", "2025-06-18")
	sendBody(t, st, mcpCall, true)
	recv(t, st)
	must(t, st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseHeaders{
		ResponseHeaders: &extprocv3.HttpHeaders{Headers: hdrs(":status", "200", "content-type", "text/event-stream")}}}))
	recv(t, st)
	events := []string{
		"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"sampling/createMessage\",\"params\":{}}\n\n",
		"event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\nevent: mess",
		"age\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"content\":[]}}\n\n",
	}
	for i, c := range events {
		must(t, st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseBody{
			ResponseBody: &extprocv3.HttpBody{Body: []byte(c), EndOfStream: i == len(events)-1}}}))
		recv(t, st)
	}
	must(t, st.CloseSend())
	rec := h.waitRecords(t, 1)[0]
	if !rec.WouldDeny {
		t.Fatalf("record: %+v", rec)
	}
	want := &MCPRecord{ProtocolVersion: "2025-06-18", Methods: []string{"tools/call"}, Tools: []string{"get_weather"},
		ResponseMessages: 3, ServerRequests: []string{"sampling/createMessage"}}
	if !reflect.DeepEqual(rec.MCP, want) {
		t.Fatalf("MCP record = %+v", rec.MCP)
	}
	a := rec.C7().Attrs()
	for k, v := range map[string]any{"gateway.mcp_server": "mcp.example.com", "gateway.mcp_method": "tools/call", "gateway.mcp_tool": "get_weather",
		"gateway.mcp_protocol_version": "2025-06-18", "gateway.mcp_server_requests": "sampling/createMessage", "gateway.mcp_response_messages": 3,
		"would_deny": true} {
		if a[k] != v {
			t.Errorf("%s = %v, want %v", k, a[k], v)
		}
	}
}

func TestModelRecordHasNoMCP(t *testing.T) {
	st, h := start(t, Config{Evaluator: allowAll()})
	sendHeaders(t, st)
	sendBody(t, st, reqBody, true)
	recv(t, st)
	must(t, st.CloseSend())
	rec := h.waitRecords(t, 1)[0]
	if rec.MCP != nil {
		t.Fatalf("MCP record on a model request: %+v", rec.MCP)
	}
	if _, ok := rec.C7().Attrs()["gateway.mcp_server"]; ok {
		t.Fatal("mcp_server attribute on a model request")
	}
}

// On a headers-only route an MCP request with a body is Unreadable, not read as empty; one with no body is not.
func TestMCPHeadersOnlyRoute(t *testing.T) {
	for _, tc := range []struct {
		name       string
		eos        bool
		unreadable bool
	}{
		{"body not sent", false, true},
		{"no body", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, h := start(t, Config{Evaluator: allowAll()})
			must(t, st.Send(&extprocv3.ProcessingRequest{Attributes: srcAttrs(testSource),
				ProtocolConfig: &extprocv3.ProtocolConfiguration{RequestBodyMode: extprocfilterv3.ProcessingMode_NONE},
				Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{EndOfStream: tc.eos,
					Headers: hdrs(":method", "POST", ":path", "/mcp", ":authority", "mcp.example.com", "mcp-protocol-version", "2025-06-18")}}}))
			recv(t, st)
			if got := h.eval.lastRequest().MCP; got == nil || len(got.Calls) != 0 || got.Unreadable != tc.unreadable {
				t.Fatalf("MCP = %+v", got)
			}
		})
	}
}

// A request with a model is a model request whatever its headers, for Evaluate, the deny and the record.
func TestModelRequestWithMCPHeaderIsNotMCP(t *testing.T) {
	ev := &mcpEval{fakeEval: enforceDeny()}
	st, h := start(t, Config{Evaluator: ev})
	sendHeaders(t, st, "mcp-protocol-version", "2025-06-18", "mcp-session-id", "s-1")
	sendBody(t, st, reqBody, true)
	if got := immediateBody(recv(t, st)); got != fakeDenyBody(fakeRuleID) {
		t.Fatalf("deny body = %s", got)
	}
	if got := ev.lastRequest(); got.MCP != nil || !got.HasModel {
		t.Fatalf("Evaluate got MCP %+v, has model %v", got.MCP, got.HasModel)
	}
	must(t, st.CloseSend())
	if rec := h.waitRecords(t, 1)[0]; rec.MCP != nil {
		t.Fatalf("MCP record on a model request: %+v", rec.MCP)
	}
	if len(ev.got) != 0 {
		t.Fatalf("MCPDenyResponse called %d times", len(ev.got))
	}
}

// utf7Smuggle reads as tools/list byte by byte; decoded as UTF-7 it is tools/call delete_repo.
const utf7Smuggle = `{"jsonrpc":"2.0","id":1,"method":"tools/list","x":"+ACIALAAiAG0AZQB0AGgAbwBkACIAOgAiAHQAbwBvAGwAcwAvAGMAYQBsAGwAIgAsACIAcABhAHIAYQBtAHMAIgA6AHsAIgBuAGEAbQBlACIAOgAiAGQAZQBsAGUAdABlAF8AcgBlAHAAbwAiAH0ALAAiAHkAIgA6ACI-"}`

// A charset other than UTF-8 makes the body Unreadable, so a UTF-7 string cannot hide a call; UTF-8 does not.
func TestMCPCharset(t *testing.T) {
	for _, tc := range []struct {
		contentType string
		unreadable  bool
	}{
		{"application/json; charset=utf-7", true},
		{`application/json; charset="UTF-7"`, true},
		{"application/json; charset=utf-16le", true},
		{`application/json; charset="UTF-8"`, false},
		{"application/json", false},
	} {
		t.Run(tc.contentType, func(t *testing.T) {
			st, h := start(t, Config{Evaluator: allowAll()})
			sendMCPHeaders(t, st, "mcp-protocol-version", "2025-06-18", "mcp-method", "tools/list", "content-type", tc.contentType)
			sendBody(t, st, utf7Smuggle, true)
			recv(t, st)
			if got := h.eval.lastRequest().MCP; got == nil || got.Unreadable != tc.unreadable {
				t.Fatalf("MCP = %+v", got)
			}
		})
	}
}

// classifyBody decodes one gzip or deflate coding and reads an ASCII-compatible charset while 7-bit; any other body fails to read.
func TestClassifyBody(t *testing.T) {
	const b, utf8Body, latin1Body = `{"model":"m"}`, `{"m":"\u00e9"}`, "{\"m\":\"\xe9\"}"
	var gz, zl bytes.Buffer
	gw, zw := gzip.NewWriter(&gz), zlib.NewWriter(&zl)
	_, _ = gw.Write([]byte(b))
	_, _ = zw.Write([]byte(b))
	_ = gw.Close()
	_ = zw.Close()
	for _, tc := range []struct {
		h    http.Header
		body string
		want string // what Classify reads; "" is a body that fails to read
	}{
		{http.Header{}, b, b},
		{http.Header{"Content-Encoding": {"identity"}}, b, b},
		{http.Header{"Content-Encoding": {"gzip"}}, gz.String(), b},
		{http.Header{"Content-Encoding": {"identity", "X-Gzip"}}, gz.String(), b},
		{http.Header{"Content-Encoding": {"deflate"}}, zl.String(), b},
		{http.Header{"Content-Encoding": {"gzip"}}, b, ""},
		{http.Header{"Content-Encoding": {"gzip"}}, "", ""},
		{http.Header{"Content-Encoding": {"deflate"}}, "", ""},
		{http.Header{"Content-Encoding": {"identity, br"}}, b, ""},
		{http.Header{"Content-Encoding": {"gzip", "gzip"}}, gz.String(), ""},
		{http.Header{"Content-Type": {"application/json; charset=utf-8"}}, b, b},
		{http.Header{}, "{\x00\"\x00m\x00\"\x00}\x00", ""},
		{http.Header{"Content-Type": {"application/json; charset=utf8"}}, utf8Body, utf8Body},
		{http.Header{"Content-Type": {"application/json; charset=iso-8859-1"}}, b, b},
		{http.Header{"Content-Type": {"application/json; charset=iso-8859-1"}}, latin1Body, ""},
		{http.Header{"Content-Type": {"application/json", "text/plain; charset=utf-16"}}, b, ""},
		{http.Header{"Content-Type": {"application/json; charset=utf-7; ;"}}, b, ""},
	} {
		rc := classifyBody(tc.h, strings.NewReader(tc.body))
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if (err == nil) != (tc.want != "") || (err == nil && string(got) != tc.want) {
			t.Errorf("%v %q: read %q, %v", tc.h, tc.body, got, err)
		}
	}
}

// A POST that accepts JSON and an event stream is MCP without an MCP header, so a body it cannot read is Unreadable, not "not MCP".
func TestMCPByAccept(t *testing.T) {
	utf16 := string([]byte{'{', 0, '"', 0, 'm', 0})
	for _, tc := range []struct {
		name string
		kv   []string
		body string
	}{
		{"compressed", []string{"content-encoding", "gzip"}, "\x1f\x8b\x08\x00"},
		{"utf-16le", nil, utf16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, h := start(t, Config{Evaluator: allowAll()})
			sendMCPHeaders(t, st, tc.kv...)
			sendBody(t, st, tc.body, true)
			recv(t, st)
			if got := h.eval.lastRequest().MCP; got == nil || !got.Unreadable {
				t.Fatalf("MCP = %+v", got)
			}
		})
	}
	t.Run("headers-only route", func(t *testing.T) {
		st, h := start(t, Config{Evaluator: allowAll()})
		must(t, st.Send(&extprocv3.ProcessingRequest{Attributes: srcAttrs(testSource),
			ProtocolConfig: &extprocv3.ProtocolConfiguration{RequestBodyMode: extprocfilterv3.ProcessingMode_NONE},
			Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{
				Headers: hdrs(":method", "POST", ":path", "/mcp", ":authority", "mcp.example.com", "accept", "application/json, text/event-stream")}}}))
		recv(t, st)
		if got := h.eval.lastRequest().MCP; got == nil || !got.Unreadable {
			t.Fatalf("MCP = %+v", got)
		}
	})
	// Negative controls: one of the two types, or a GET, is not the MCP shape.
	for _, kv := range [][]string{{":method", "POST", "accept", "application/json"}, {":method", "POST", "accept", "text/event-stream"}, {":method", "GET", "accept", "application/json, text/event-stream"}} {
		st, h := start(t, Config{Evaluator: allowAll()})
		must(t, st.Send(&extprocv3.ProcessingRequest{Attributes: srcAttrs(testSource),
			Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{
				Headers: hdrs(append([]string{":path", "/mcp", ":authority", "mcp.example.com", "content-type", "application/json"}, kv...)...)}}}))
		recv(t, st)
		sendBody(t, st, `{"a":1}`, true)
		recv(t, st)
		if got := h.eval.lastRequest().MCP; got != nil {
			t.Fatalf("%v: MCP = %+v", kv, got)
		}
	}
}

// When Classify never returns, the deny is DenyResponse and the record agrees that the request was not classed MCP.
func TestMCPClassifyFailedDenyAndRecordAgree(t *testing.T) {
	stall := make(chan struct{})
	t.Cleanup(func() { close(stall) })
	ev := &mcpEval{fakeEval: enforceDeny()}
	ev.classifyHook = func(io.Reader) { <-stall }
	st, h := start(t, Config{Evaluator: ev, ChunkBudget: testBudget})
	sendMCPHeaders(t, st, "mcp-protocol-version", "2025-06-18")
	sendBody(t, st, mcpCall, true)
	if r := recv(t, st); !is403(r) || immediateBody(r) != fakeDenyBody(RuleEvaluatorTimeout) {
		t.Fatalf("response = %v", r)
	}
	must(t, st.CloseSend())
	if rec := h.waitRecords(t, 1)[0]; rec.MCP != nil || rec.Verdict.Rule != RuleEvaluatorTimeout {
		t.Fatalf("record: MCP %+v, verdict %+v", rec.MCP, rec.Verdict)
	}
	if len(ev.got) != 0 {
		t.Fatalf("MCPDenyResponse called %d times", len(ev.got))
	}
}

// Repeated Content-Encoding or Mcp-Method headers are read in full: any non-identity encoding, or any method the body does not match, is Unreadable.
func TestMCPRepeatedHeaders(t *testing.T) {
	for _, tc := range []struct {
		name       string
		kv         []string
		unreadable bool
	}{
		{"identity then gzip", []string{"content-encoding", "identity", "content-encoding", "gzip"}, true},
		{"gzip then identity", []string{"content-encoding", "gzip", "content-encoding", "identity"}, true},
		{"two methods", []string{"mcp-method", "tools/call", "mcp-method", "tools/list"}, true},
		{"two methods, the body matches the last", []string{"mcp-method", "tools/list", "mcp-method", "tools/call"}, true},
		{"the same method twice", []string{"mcp-method", "tools/call", "mcp-method", "tools/call"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, h := start(t, Config{Evaluator: allowAll()})
			sendMCPHeaders(t, st, append([]string{"mcp-protocol-version", "2025-06-18"}, tc.kv...)...)
			sendBody(t, st, mcpCall, true)
			recv(t, st)
			if got := h.eval.lastRequest().MCP; got == nil || got.Unreadable != tc.unreadable {
				t.Fatalf("MCP = %+v", got)
			}
		})
	}
}
