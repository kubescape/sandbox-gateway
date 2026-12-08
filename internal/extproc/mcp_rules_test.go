package extproc

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"sigs.k8s.io/yaml"

	"github.com/kubescape/sandbox-gateway/internal/lookup"
	"github.com/kubescape/sandbox-gateway/pkg/evaluator"
	"github.com/kubescape/sandbox-gateway/pkg/plugin"
	"github.com/kubescape/sandbox-gateway/pkg/providers"
)

// managedAndMCP is a pod under the model rules and the MCP rules at once.
const managedAndMCP = `
default: {llm: deny, mcp: deny, other: audit}
rules:
  - name: approvedModelProviders/http-confine
    target: {destClass: [modelProvider]}
    action: deny
    except:
      - target: {llm: {provider: [anthropic], model: ["claude-*"]}}
    origin: http/M1+M2
  - name: approvedModelProviders/http-models
    target: {destClass: [modelProvider], llm: {provider: [anthropic], model: ["claude-*"]}}
    action: allow
    origin: http/M1+M2
  - name: approvedMcpServers/http-confine
    target: {destClass: [mcp]}
    action: deny
    except:
      - target: {mcp: {server: [mcp.approved.example.com]}}
    origin: http/T1
  - name: approvedMcpServers/http-servers
    target: {mcp: {server: [mcp.approved.example.com]}}
    action: allow
    origin: http/T1
`

func startWithRules(t *testing.T) (extprocv3.ExternalProcessor_ProcessClient, *harness) {
	t.Helper()
	return startWithSection(t, managedAndMCP)
}

func startWithSection(t *testing.T, doc string) (extprocv3.ExternalProcessor_ProcessClient, *harness) {
	t.Helper()
	var h v1alpha1.HTTPSection
	if err := yaml.UnmarshalStrict([]byte(doc), &h); err != nil {
		t.Fatal(err)
	}
	s := plugin.PolicySection{Ref: plugin.PolicyRef{UID: "uid-r", Generation: 1}, Mode: "enforce", HTTP: h}
	return start(t, Config{Evaluator: evaluator.New(providers.Registry{}), Policies: policies(s),
		Lookup: workloadWith(lookup.PolicyRef{UID: "uid-r", Generation: 1})})
}

func sendRaw(t *testing.T, st extprocv3.ExternalProcessor_ProcessClient, body string, kv ...string) *extprocv3.ProcessingResponse {
	t.Helper()
	must(t, st.Send(&extprocv3.ProcessingRequest{Attributes: srcAttrs(testSource),
		Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{Headers: hdrs(kv...)}}}))
	recv(t, st)
	sendBody(t, st, body, true)
	return recv(t, st)
}

type rpcErr struct {
	ID    json.RawMessage `json:"id"`
	Error struct {
		Code    int               `json:"code"`
		Message string            `json:"message"`
		Data    map[string]string `json:"data"`
	} `json:"error"`
}

// The rule evaluator through the processor: an unapproved MCP server gets the
// JSON-RPC error for its call, and MCP headers on a model request do not take
// it out of the model rules.
func TestMCPRulesThroughTheProcessor(t *testing.T) {
	mcpHeaders := func(host string, kv ...string) []string {
		return append([]string{":method", "POST", ":path", "/mcp", ":authority", host, "content-type", "application/json"}, kv...)
	}
	both := "application/json, text/event-stream"

	st, h := startWithRules(t)
	ir := sendRaw(t, st, mcpCall, mcpHeaders("mcp.other.example.com", "accept", both)...).GetImmediateResponse()
	var e rpcErr
	if err := json.Unmarshal(ir.GetBody(), &e); err != nil || ir.GetStatus().GetCode() != 200 || string(e.ID) != "7" ||
		e.Error.Code != evaluator.MCPDeniedCode || e.Error.Data["rule"] != "approvedMcpServers/http-confine" || e.Error.Data["origin"] != "http/T1" {
		t.Fatalf("unapproved server: %v %s", ir.GetStatus(), ir.GetBody())
	}
	must(t, st.CloseSend())
	if rec := h.waitRecords(t, 1)[0]; rec.MCP == nil || rec.Verdict.Rule != "approvedMcpServers/http-confine" || rec.Ended != "denied" {
		t.Fatalf("record: %+v", rec)
	}

	// Negative control: the approved server passes.
	st, _ = startWithRules(t)
	if r := sendRaw(t, st, mcpCall, mcpHeaders("mcp.approved.example.com", "accept", both)...); r.GetImmediateResponse() != nil {
		t.Fatalf("approved server blocked: %s", r.GetImmediateResponse().GetBody())
	}

	// A spoofed MCP header on a model call: the model rules decide, and the deny is the provider's.
	for model, blocked := range map[string]bool{"gpt-5": true, "claude-opus-5-5": false} {
		st, h = startWithRules(t)
		r := sendRaw(t, st, `{"model":"`+model+`"}`, ":method", "POST", ":path", "/v1/messages", ":authority", "api.anthropic.com",
			"content-type", "application/json", "accept", both, "mcp-protocol-version", "2025-06-18", "mcp-session-id", "s-1")
		if got := r.GetImmediateResponse() != nil; got != blocked {
			t.Fatalf("%s: blocked %v", model, got)
		}
		if blocked && (r.GetImmediateResponse().GetStatus().GetCode() != 403 || strings.Contains(string(r.GetImmediateResponse().GetBody()), "jsonrpc")) {
			t.Fatalf("%s: deny %v %s", model, r.GetImmediateResponse().GetStatus(), r.GetImmediateResponse().GetBody())
		}
		must(t, st.CloseSend())
		rec := h.waitRecords(t, 1)[0]
		if want := map[bool]string{true: "approvedModelProviders/http-confine", false: "approvedModelProviders/http-models"}[blocked]; rec.MCP != nil || rec.Verdict.Rule != want {
			t.Fatalf("%s: record MCP %+v, rule %q", model, rec.MCP, rec.Verdict.Rule)
		}
	}

	// A client that accepts only an event stream gets the error as an event.
	st, _ = startWithRules(t)
	ir = sendRaw(t, st, mcpCall, mcpHeaders("mcp.other.example.com", "accept", "text/event-stream", "mcp-protocol-version", "2025-06-18")...).GetImmediateResponse()
	if ir.GetStatus().GetCode() != 200 || !strings.HasPrefix(string(ir.GetBody()), "event: message\ndata: {") || !strings.Contains(string(ir.GetBody()), `"id":7`) ||
		!hasHeader(ir, "content-type", "text/event-stream") {
		t.Fatalf("event stream: %v %v %q", ir.GetStatus(), ir.GetHeaders(), ir.GetBody())
	}

	// A batch cut at MaxCalls: 403 with a null id, so no call waits for an answer that never comes.
	var b strings.Builder
	b.WriteString("[")
	for i := range 70 {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"jsonrpc":"2.0","id":` + strconv.Itoa(i) + `,"method":"tools/call","params":{"name":"x"}}`)
	}
	b.WriteString("]")
	st, h = startWithRules(t)
	ir = sendRaw(t, st, b.String(), mcpHeaders("mcp.other.example.com", "accept", both)...).GetImmediateResponse()
	if err := json.Unmarshal(ir.GetBody(), &e); err != nil || ir.GetStatus().GetCode() != 403 || string(e.ID) != "null" {
		t.Fatalf("cut batch: %v %s", ir.GetStatus(), ir.GetBody())
	}
	must(t, st.CloseSend())
	if rec := h.waitRecords(t, 1)[0]; rec.MCP == nil || !rec.MCP.Truncated || !rec.MCP.Batch {
		t.Fatalf("cut batch record: %+v", rec.MCP)
	} else if a := rec.C7().Attrs(); a["gateway.mcp_truncated"] != true || a["gateway.mcp_batch"] != true {
		t.Fatalf("cut batch attributes: %v", a)
	}
}

func hasHeader(ir *extprocv3.ImmediateResponse, k, v string) bool {
	for _, h := range ir.GetHeaders().GetSetHeaders() {
		if h.GetHeader().GetKey() == k && string(h.GetHeader().GetRawValue()) == v {
			return true
		}
	}
	return false
}

// The record says when the body could not be read, and the event-stream preference reaches the evaluator.
func TestMCPRecordUnreadableAndEventStream(t *testing.T) {
	st, h := start(t, Config{Evaluator: allowAll()})
	must(t, st.Send(&extprocv3.ProcessingRequest{Attributes: srcAttrs(testSource),
		Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{Headers: hdrs(":method", "POST",
			":path", "/mcp", ":authority", "mcp.example.com", "accept", "text/event-stream", "mcp-protocol-version", "2025-06-18",
			"content-encoding", "gzip")}}}))
	recv(t, st)
	sendBody(t, st, "\x1f\x8b\x08\x00", true)
	recv(t, st)
	if got := h.eval.lastRequest().MCP; got == nil || !got.EventStream || !got.Unreadable {
		t.Fatalf("MCP = %+v", got)
	}
	must(t, st.CloseSend())
	rec := h.waitRecords(t, 1)[0]
	if rec.MCP == nil || !rec.MCP.Unreadable || rec.C7().Attrs()["gateway.mcp_unreadable"] != true {
		t.Fatalf("record: %+v", rec.MCP)
	}
	// Negative controls: a client that accepts JSON too, or any type, is answered in JSON; a readable body is not unreadable.
	for _, accept := range []string{"application/json, text/event-stream", "text/event-stream, */*", "text/event-stream, application/*"} {
		st, h := start(t, Config{Evaluator: allowAll()})
		sendRaw(t, st, mcpCall, ":method", "POST", ":path", "/mcp", ":authority", "mcp.example.com", "accept", accept)
		if got := h.eval.lastRequest().MCP; got == nil || got.EventStream || got.Unreadable {
			t.Fatalf("accept %q: MCP = %+v", accept, got)
		}
		must(t, st.CloseSend())
		if rec := h.waitRecords(t, 1)[0]; rec.MCP == nil || rec.MCP.Unreadable || rec.C7().Attrs()["gateway.mcp_unreadable"] != nil {
			t.Fatalf("accept %q: record %+v", accept, rec.MCP)
		}
	}
}

// onlyAnthropic approves one model provider; MCP falls to an audit default.
const onlyAnthropic = `
default: {llm: deny, mcp: audit, other: audit}
rules:
  - name: approvedModelProviders/http-confine
    target: {destClass: [modelProvider]}
    action: deny
    except:
      - target: {llm: {provider: [anthropic]}}
`

// An MCP header or the MCP Accept on a provider call with no model and no JSON-RPC body does not move it out of the model rules.
func TestMCPHeadersDoNotFreeAProviderCall(t *testing.T) {
	batch := `{"input_file_id":"file-abc","endpoint":"/v1/chat/completions"}`
	rpc := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	for _, c := range []struct {
		name, path, body string
		kv               []string
		blocked          bool
	}{
		{"batches with an MCP header", "/v1/batches", batch, []string{"mcp-protocol-version", "2025-06-18"}, true},
		{"batches with the MCP accept", "/v1/batches", batch, []string{"accept", "application/json, text/event-stream"}, true},
		{"runs with a session header", "/v1/threads/runs", `{"assistant_id":"a"}`, []string{"mcp-session-id", "s-1"}, true},
		{"UTF-16 body with an MCP header", "/v1/batches", "{\x00\"\x00", []string{"mcp-protocol-version", "2025-06-18"}, true},
		// Negative controls: a JSON-RPC body, or no body, on the provider host is MCP and falls to the mcp default.
		{"JSON-RPC body", "/mcp", rpc, []string{"mcp-protocol-version", "2025-06-18"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			st, h := startWithSection(t, onlyAnthropic)
			r := sendRaw(t, st, c.body, append([]string{":method", "POST", ":path", c.path, ":authority", "api.openai.com",
				"content-type", "application/json"}, c.kv...)...)
			if got := r.GetImmediateResponse() != nil; got != c.blocked {
				t.Fatalf("blocked %v, want %v", got, c.blocked)
			}
			must(t, st.CloseSend())
			rec := h.waitRecords(t, 1)[0]
			want := map[bool]string{true: "approvedModelProviders/http-confine", false: "default/mcp"}[c.blocked]
			if rec.Verdict.Rule != want || (rec.MCP == nil) == !c.blocked {
				t.Fatalf("rule %q, MCP %+v", rec.Verdict.Rule, rec.MCP)
			}
		})
	}
	t.Run("stream open", func(t *testing.T) {
		st, h := startWithSection(t, onlyAnthropic)
		must(t, st.Send(&extprocv3.ProcessingRequest{Attributes: srcAttrs(testSource),
			Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{EndOfStream: true,
				Headers: hdrs(":method", "GET", ":path", "/mcp", ":authority", "api.openai.com", "mcp-protocol-version", "2025-06-18")}}}))
		recv(t, st)
		must(t, st.CloseSend())
		if rec := h.waitRecords(t, 1)[0]; rec.Verdict.Rule != "default/mcp" || rec.MCP == nil {
			t.Fatalf("rule %q, MCP %+v", rec.Verdict.Rule, rec.MCP)
		}
	})
}

// A JSON body in UTF-16 or UTF-32, or with another declared charset, is an unreadable MCP candidate without any MCP header, so an mcp.method deny holds.
func TestWideJSONBodyIsUnreadableMCP(t *testing.T) {
	const denyCalls = `
default: {llm: deny, mcp: allow, other: allow}
rules:
  - name: no-calls
    target: {mcp: {method: [tools/call]}}
    action: deny
`
	utf16 := func(s string, bom bool) string {
		var b strings.Builder
		if bom {
			b.WriteString("\xff\xfe")
		}
		for _, r := range s {
			b.WriteByte(byte(r))
			b.WriteByte(0)
		}
		return b.String()
	}
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm"}}`
	for _, c := range []struct {
		name, ct, body string
		blocked        bool
	}{
		{"UTF-16LE", "application/json", utf16(call, false), true},
		{"UTF-16LE with a BOM", "application/json", utf16(call, true), true},
		{"UTF-16BE", "application/json", "\x00" + strings.Join(strings.Split(call, ""), "\x00"), true},
		{"declared charset", "application/json; charset=utf-16", call, true},
		{"no Content-Type", "", utf16(call, false), true},
		// Negative controls: UTF-8 JSON that is not JSON-RPC, binary data and a non-JSON type are not MCP.
		{"UTF-8 other JSON", "application/json", `{"a":1}`, false},
		{"binary", "application/octet-stream", utf16(call, false), false},
		{"NULs that do not start JSON", "", "\x00\x01\x02\x03", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			st, h := startWithSection(t, denyCalls)
			kv := []string{":method", "POST", ":path", "/mcp", ":authority", "mcp.example.com", "accept", "application/json"}
			if c.ct != "" {
				kv = append(kv, "content-type", c.ct)
			}
			r := sendRaw(t, st, c.body, kv...)
			if got := r.GetImmediateResponse() != nil; got != c.blocked {
				t.Fatalf("blocked %v, want %v", got, c.blocked)
			}
			must(t, st.CloseSend())
			if rec := h.waitRecords(t, 1)[0]; (rec.MCP != nil && rec.MCP.Unreadable) != c.blocked {
				t.Fatalf("MCP record %+v", rec.MCP)
			}
		})
	}
}
