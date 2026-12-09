package extproc

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"slices"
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

	// A trailing message or an unfinished batch: the processor read one call of more, so the answer is 403 with a null id.
	for name, body := range map[string]string{
		"trailing message": `{"jsonrpc":"2.0","id":1,"method":"ping"}{"jsonrpc":"2.0","id":2,"method":"tools/call"}`,
		"unfinished batch": `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"tools/call"`,
	} {
		st, _ = startWithRules(t)
		ir = sendRaw(t, st, body, mcpHeaders("mcp.other.example.com", "accept", both)...).GetImmediateResponse()
		if err := json.Unmarshal(ir.GetBody(), &e); err != nil || ir.GetStatus().GetCode() != 403 || string(e.ID) != "null" {
			t.Fatalf("%s: %v %s", name, ir.GetStatus(), ir.GetBody())
		}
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
		// Negative control: a JSON-RPC body on the provider host is MCP and falls to the mcp default.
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
	// A body-less GET or DELETE with only MCP headers stays a provider call; on another host it is MCP.
	for _, c := range []struct {
		method, host, rule string
		mcp                bool
	}{
		{"GET", "api.openai.com", "approvedModelProviders/http-confine", false},
		{"DELETE", "api.openai.com", "approvedModelProviders/http-confine", false},
		// Negative controls: the same requests to a host that is not a provider.
		{"GET", "mcp.example.com", "default/mcp", true},
		{"DELETE", "mcp.example.com", "default/mcp", true},
	} {
		t.Run(c.method+" "+c.host, func(t *testing.T) {
			st, h := startWithSection(t, onlyAnthropic)
			must(t, st.Send(&extprocv3.ProcessingRequest{Attributes: srcAttrs(testSource),
				Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{EndOfStream: true,
					Headers: hdrs(":method", c.method, ":path", "/v1/files/file-abc", ":authority", c.host,
						"mcp-protocol-version", "2025-06-18", "mcp-session-id", "s-1")}}}))
			recv(t, st)
			must(t, st.CloseSend())
			if rec := h.waitRecords(t, 1)[0]; rec.Verdict.Rule != c.rule || (rec.MCP != nil) != c.mcp {
				t.Fatalf("rule %q, MCP %+v", rec.Verdict.Rule, rec.MCP)
			}
		})
	}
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

func gzipped(t *testing.T, s string) string {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, err := w.Write([]byte(s))
	must(t, err)
	must(t, w.Close())
	return b.String()
}

func zlibbed(t *testing.T, s string) string {
	t.Helper()
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	_, err := w.Write([]byte(s))
	must(t, err)
	must(t, w.Close())
	return b.String()
}

func rawDeflated(t *testing.T, s string) string {
	t.Helper()
	var b bytes.Buffer
	w, err := flate.NewWriter(&b, flate.DefaultCompression)
	must(t, err)
	_, err = w.Write([]byte(s))
	must(t, err)
	must(t, w.Close())
	return b.String()
}

// wide writes s in UTF-32, big- or little-endian, after a byte order mark.
func wide32(s string, bigEndian bool) string {
	var b strings.Builder
	for _, r := range "\uFEFF" + s {
		u := []byte{byte(r >> 24), byte(r >> 16), byte(r >> 8), byte(r)}
		if !bigEndian {
			slices.Reverse(u)
		}
		b.Write(u)
	}
	return b.String()
}

// A compressed body is decoded and read; a coding or charset the scanner cannot undo makes a JSON body unreadable MCP, and a readable one is scanned.
func TestMCPBodyCodingsAndCharsets(t *testing.T) {
	const denyCalls = `
default: {llm: deny, mcp: allow, other: allow}
rules:
  - name: no-calls
    target: {mcp: {method: [tools/call]}}
    action: deny
`
	toolsCall := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm"}}`
	toolsList := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	rest := `{"name":"widget","count":3}`
	utf16 := "{\x00\"\x00j\x00"
	const (
		notMCP = iota
		read   // MCP with its methods known
		unreadable
	)
	for _, c := range []struct {
		name    string
		kv      []string
		body    string
		chunk   int // send the body in chunks of this size; 0 is one chunk
		blocked bool
		want    int
		method  string
	}{
		{"gzip", []string{"content-encoding", "gzip"}, gzipped(t, toolsCall), 0, true, read, "tools/call"},
		{"gzip, allowed method", []string{"content-encoding", "gzip"}, gzipped(t, toolsList), 0, false, read, "tools/list"},
		{"gzip in small chunks", []string{"content-encoding", "gzip"}, gzipped(t, toolsCall), 3, true, read, "tools/call"},
		{"x-gzip", []string{"content-encoding", "x-gzip"}, gzipped(t, toolsCall), 0, true, read, "tools/call"},
		{"deflate", []string{"content-encoding", "Deflate"}, zlibbed(t, toolsCall), 0, true, read, "tools/call"},
		{"identity and gzip", []string{"content-encoding", "identity", "content-encoding", "gzip"}, gzipped(t, toolsCall), 0, true, read, "tools/call"},
		{"gzip under the cap", []string{"content-encoding", "gzip"}, gzipped(t, strings.Repeat(" ", 1<<20)+toolsList), 0, false, read, "tools/list"},
		{"br", []string{"content-encoding", "br"}, "\x0b\x02\x80" + toolsList, 0, true, unreadable, ""},
		{"zstd", []string{"content-encoding", "zstd"}, toolsList, 0, true, unreadable, ""},
		{"two codings", []string{"content-encoding", "gzip, gzip"}, gzipped(t, gzipped(t, toolsList)), 0, true, unreadable, ""},
		{"raw deflate", []string{"content-encoding", "deflate"}, rawDeflated(t, toolsList), 0, true, unreadable, ""},
		{"corrupt gzip", []string{"content-encoding", "gzip"}, gzipped(t, toolsList)[:20], 0, true, unreadable, ""},
		{"gzip then data", []string{"content-encoding", "gzip"}, gzipped(t, toolsList) + toolsCall, 0, true, unreadable, ""},
		{"deflate then data", []string{"content-encoding", "deflate"}, zlibbed(t, toolsList) + toolsCall, 0, true, unreadable, ""},
		{"gzip over the cap", []string{"content-encoding", "gzip"}, gzipped(t, strings.Repeat(" ", maxInflated)+toolsList), 0, true, unreadable, ""},
		{"gzip over 5 MiB", []string{"content-encoding", "gzip"}, gzipped(t, strings.Repeat(" ", 5<<20)+toolsList), 0, true, unreadable, ""},
		{"gzip of UTF-16", []string{"content-encoding", "gzip"}, gzipped(t, utf16), 0, true, unreadable, ""},
		{"us-ascii, a call", []string{"content-type", "application/json; charset=us-ascii"}, toolsCall, 0, true, read, "tools/call"},
		{"utf8 alias, a non-ASCII call", []string{"content-type", "application/json; charset=UTF8"}, strings.Replace(toolsCall, "rm", "café", 1), 0, true, read, "tools/call"},
		{"latin-1, a high byte", []string{"content-type", "application/json; charset=ISO-8859-1"}, `{"name":"caf` + "\xe9" + `"}`, 0, true, unreadable, ""},
		{"us-ascii, a NUL", []string{"content-type", "application/json; charset=us-ascii"}, "{\"a\":\"\x00\"}", 0, true, unreadable, ""},
		{"UTF-7", []string{"content-type", "application/json; charset=utf-7"}, rest, 0, true, unreadable, ""},
		{"ISO-2022-JP", []string{"content-type", "application/json; charset=iso-2022-jp"}, rest, 0, true, unreadable, ""},
		{"unknown charset", []string{"content-type", "application/json; charset=x-made-up"}, rest, 0, true, unreadable, ""},
		{"UTF-32BE with a BOM", []string{"content-type", "application/json"}, wide32(toolsCall, true), 0, true, unreadable, ""},
		{"UTF-32LE with a BOM", []string{"content-type", "application/json"}, wide32(toolsCall, false), 0, true, unreadable, ""},
		{"JSON in a second Content-Type", []string{"content-type", "text/plain", "content-type", "application/json"}, utf16, 0, true, unreadable, ""},
		// Negative controls: ordinary JSON, compressed or in an ASCII-compatible charset, and a body no Content-Type calls JSON, are not MCP.
		{"gzip of other JSON", []string{"content-encoding", "gzip"}, gzipped(t, rest), 0, false, notMCP, ""},
		{"us-ascii, other JSON", []string{"content-type", "application/json; charset=us-ascii"}, rest, 0, false, notMCP, ""},
		{"latin-1, other JSON", []string{"content-type", "application/json; charset=iso-8859-1"}, rest, 0, false, notMCP, ""},
		{"windows-1252, other JSON", []string{"content-type", "application/json; charset=windows-1252"}, rest, 0, false, notMCP, ""},
		{"utf8 alias, non-ASCII JSON", []string{"content-type", "application/json; charset=utf8"}, `{"name":"café"}`, 0, false, notMCP, ""},
		{"no JSON Content-Type", []string{"content-type", "text/plain", "content-type", "application/octet-stream"}, utf16, 0, false, notMCP, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			st, h := startWithSection(t, denyCalls)
			kv := append([]string{":method", "POST", ":path", "/mcp", ":authority", "mcp.example.com", "accept", "application/json"}, c.kv...)
			var r *extprocv3.ProcessingResponse
			if c.chunk == 0 {
				r = sendRaw(t, st, c.body, kv...)
			} else {
				must(t, st.Send(&extprocv3.ProcessingRequest{Attributes: srcAttrs(testSource),
					Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{Headers: hdrs(kv...)}}}))
				recv(t, st)
				for i := 0; i < len(c.body); i += c.chunk {
					end := min(i+c.chunk, len(c.body))
					sendBody(t, st, c.body[i:end], end == len(c.body))
					if i > 0 || end == len(c.body) {
						r = recv(t, st) // the first chunk is held back
					}
				}
			}
			if got := r.GetImmediateResponse() != nil; got != c.blocked {
				t.Fatalf("blocked %v, want %v", got, c.blocked)
			}
			must(t, st.CloseSend())
			m := h.waitRecords(t, 1)[0].MCP
			got := notMCP
			switch {
			case m != nil && m.Unreadable:
				got = unreadable
			case m != nil:
				got = read
			}
			if got != c.want || (c.method != "" && !slices.Equal(m.Methods, []string{c.method})) {
				t.Fatalf("MCP record %+v, want kind %d method %q", m, c.want, c.method)
			}
		})
	}
}

// The decoder stops once the scanner can learn nothing more, so a large body that is not JSON-RPC costs no full decode.
func TestInflateStopsWhenTheScannerIsDone(t *testing.T) {
	filler := strings.Repeat("a", 3<<20)
	for _, c := range []struct {
		name  string
		body  string
		early bool
	}{
		{"not JSON", "x" + filler, true},
		{"data after the message", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}x` + filler, true},
		// Negative control: a message still open is decoded to its end.
		{"message still open", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"x":"` + filler + `"}}`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var m mcpState
			n := 0
			err := inflate("gzip", strings.NewReader(gzipped(t, c.body)), func(p []byte) bool {
				n += len(p)
				return m.scan(p)
			})
			if err != nil {
				t.Fatal(err)
			}
			if early := n <= 64<<10; early != c.early || (!c.early && n != len(c.body)) {
				t.Fatalf("decoded %d of %d bytes", n, len(c.body))
			}
		})
	}
}

// wide writes ASCII s in UTF-16 (size 2) or UTF-32 (size 4) with no byte order mark.
func wide(s string, size int, bigEndian bool) string {
	var b strings.Builder
	for i := range len(s) {
		u := make([]byte, size)
		u[size-1] = s[i]
		if !bigEndian {
			slices.Reverse(u)
		}
		b.Write(u)
	}
	return b.String()
}

// flipByte flips one bit of s at i, counted from the end when negative.
func flipByte(s string, i int) string {
	b := []byte(s)
	if i < 0 {
		i += len(b)
	}
	b[i] ^= 1
	return string(b)
}

// A provider body in one gzip or deflate coding, or in an ASCII-compatible charset while 7-bit, reaches Classify decoded; any other is an unknown model.
func TestEncodedModelBodies(t *testing.T) {
	const allowed, other = "claude-opus-5-5", "gpt-5"
	body := func(model string) string { return `{"model":"` + model + `","max_tokens":8,"messages":[]}` }
	gz, ct, ce := "content-encoding", "content-type", "gzip"
	for _, c := range []struct {
		name  string
		kv    []string
		body  string
		chunk int    // send the body in chunks of this size; 0 is one chunk
		model string // "" is an unknown model
	}{
		{"gzip, approved model", []string{gz, ce}, gzipped(t, body(allowed)), 0, allowed},
		{"gzip, other model", []string{gz, ce}, gzipped(t, body(other)), 0, other},
		{"x-gzip", []string{gz, "x-gzip"}, gzipped(t, body(allowed)), 0, allowed},
		{"deflate, approved model", []string{gz, "Deflate"}, zlibbed(t, body(allowed)), 0, allowed},
		{"deflate, other model", []string{gz, "deflate"}, zlibbed(t, body(other)), 0, other},
		{"identity and gzip", []string{gz, "identity", gz, ce}, gzipped(t, body(allowed)), 0, allowed},
		{"gzip in small chunks", []string{gz, ce}, gzipped(t, body(allowed)), 3, allowed},
		{"deflate in small chunks, other model", []string{gz, "deflate"}, zlibbed(t, body(other)), 2, other},
		{"gzip under the cap", []string{gz, ce}, gzipped(t, `{"model":"`+allowed+`","pad":"`+strings.Repeat(" ", 1<<20)+`"}`), 0, allowed},
		{"us-ascii", []string{ct, "application/json; charset=us-ascii"}, body(allowed), 0, allowed},
		{"windows-1252, other model", []string{ct, "application/json; charset=windows-1252"}, body(other), 0, other},
		{"gzip and latin-1", []string{gz, ce, ct, "application/json; charset=ISO-8859-1"}, gzipped(t, body(allowed)), 0, allowed},
		{"br", []string{gz, "br"}, "\x0b\x02\x80" + body(allowed), 0, ""},
		{"zstd", []string{gz, "zstd"}, body(allowed), 0, ""},
		{"two codings", []string{gz, "gzip, gzip"}, gzipped(t, gzipped(t, body(allowed))), 0, ""},
		{"gzip twice in two headers", []string{gz, ce, gz, ce}, gzipped(t, gzipped(t, body(allowed))), 0, ""},
		{"raw deflate", []string{gz, "deflate"}, rawDeflated(t, body(allowed)), 0, ""},
		{"gzip, an empty body", []string{gz, ce}, "", 0, ""},
		{"truncated gzip", []string{gz, ce}, gzipped(t, body(allowed))[:30], 0, ""},
		{"gzip with a bad CRC", []string{gz, ce}, flipByte(gzipped(t, body(allowed)), -8), 0, ""},
		{"gzip with a bad length", []string{gz, ce}, flipByte(gzipped(t, body(allowed)), -1), 0, ""},
		{"deflate with a bad checksum", []string{gz, "deflate"}, flipByte(zlibbed(t, body(allowed)), -1), 0, ""},
		// Go's gzip reads data after a member as the next member's header, so it fails there, before the trailer check; deflate hits that check.
		{"gzip then data", []string{gz, ce}, gzipped(t, body(allowed)) + body(allowed), 0, ""},
		{"gzip then zero padding", []string{gz, ce}, gzipped(t, body(allowed)) + "\x00\x00\x00\x00", 0, ""},
		{"deflate then data", []string{gz, "deflate"}, zlibbed(t, body(allowed)) + "x", 0, ""},
		{"gzip over the cap, model first", []string{gz, ce}, gzipped(t, `{"model":"`+allowed+`","pad":"`+strings.Repeat(" ", maxInflated)+`"}`), 0, ""},
		{"gzip of UTF-16", []string{gz, ce}, gzipped(t, string([]byte{0xff, 0xfe, '{', 0, '"', 0})), 0, ""},
		{"latin-1, a high byte", []string{ct, "application/json; charset=ISO-8859-1"}, `{"model":"` + allowed + `","x":"caf` + "\xe9" + `"}`, 0, ""},
		{"us-ascii, a NUL", []string{ct, "application/json; charset=us-ascii"}, `{"model":"` + allowed + `","x":"` + "\x00" + `"}`, 0, ""},
		{"gzip and us-ascii, a high byte", []string{gz, ce, ct, "application/json; charset=us-ascii"}, gzipped(t, `{"model":"`+allowed+`","x":"`+"\xff"+`"}`), 0, ""},
		{"UTF-7", []string{ct, "application/json; charset=utf-7"}, body(allowed), 0, ""},
		{"UTF-16LE, no BOM, no charset", nil, wide(body(other), 2, false), 0, ""},
		{"UTF-16BE, no BOM, no charset", nil, wide(body(other), 2, true), 0, ""},
		{"UTF-16LE, no BOM, utf-8 charset", []string{ct, "application/json; charset=utf-8"}, wide(body(other), 2, false), 0, ""},
		{"gzip of UTF-16LE, no BOM", []string{gz, ce}, gzipped(t, wide(body(other), 2, false)), 0, ""},
		{"gzip of UTF-16BE, no BOM", []string{gz, ce}, gzipped(t, wide(body(other), 2, true)), 0, ""},
		{"UTF-32LE, no BOM", nil, wide(body(other), 4, false), 0, ""},
		{"gzip of UTF-32BE, no BOM", []string{gz, ce}, gzipped(t, wide(body(other), 4, true)), 0, ""},
		{"a NUL in a UTF-8 body", nil, `{"model":"` + allowed + `","x":"` + "\x00" + `"}`, 0, ""},
		{"UTF-16", []string{ct, "application/json; charset=utf-16"}, body(allowed), 0, ""},
		{"UTF-32", []string{ct, "application/json; charset=utf-32"}, body(allowed), 0, ""},
		{"unknown charset", []string{ct, "application/json; charset=x-made-up"}, body(allowed), 0, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			st, h := startWithRules(t)
			kv := append([]string{":method", "POST", ":path", "/v1/messages", ":authority", "api.anthropic.com"}, c.kv...)
			var r *extprocv3.ProcessingResponse
			if c.chunk == 0 {
				r = sendRaw(t, st, c.body, kv...)
			} else {
				must(t, st.Send(&extprocv3.ProcessingRequest{Attributes: srcAttrs(testSource),
					Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{Headers: hdrs(kv...)}}}))
				recv(t, st)
				for i := 0; i < len(c.body); i += c.chunk {
					end := min(i+c.chunk, len(c.body))
					sendBody(t, st, c.body[i:end], end == len(c.body))
					if i > 0 || end == len(c.body) {
						r = recv(t, st) // the first chunk is held back
					}
				}
			}
			blocked := c.model != allowed
			if got := r.GetImmediateResponse() != nil; got != blocked {
				t.Fatalf("blocked %v, want %v", got, blocked)
			}
			must(t, st.CloseSend())
			rec := h.waitRecords(t, 1)[0]
			rule := map[bool]string{true: "approvedModelProviders/http-confine", false: "approvedModelProviders/http-models"}[blocked]
			if rec.Provider != "anthropic" || rec.Model != c.model || rec.ModelUnreadable != (c.model == "") || rec.Verdict.Rule != rule || rec.MCP != nil {
				t.Fatalf("record: provider %q model %q unreadable %v rule %q MCP %+v", rec.Provider, rec.Model, rec.ModelUnreadable, rec.Verdict.Rule, rec.MCP)
			}
		})
	}
}

// A model the path carries is read from the path whatever the body's coding; a Bedrock body model is decoded like any other.
func TestEncodedBodyAndBedrockModels(t *testing.T) {
	const host = "bedrock-runtime.us-east-1.amazonaws.com"
	for _, c := range []struct {
		name, path, coding, body, model string
		unreadable                      bool
	}{
		{"path model, br body", "/model/anthropic.claude-opus-5-5/invoke", "br", "\x0b\x02\x80{}", "anthropic.claude-opus-5-5", false},
		{"path model, gzip body", "/model/anthropic.claude-opus-5-5/invoke", "gzip", gzipped(t, `{"model":"other"}`), "anthropic.claude-opus-5-5", false},
		{"async-invoke, gzip body", "/async-invoke", "gzip", gzipped(t, `{"modelId":"anthropic.claude-opus-5-5"}`), "anthropic.claude-opus-5-5", false},
		{"async-invoke, br body", "/async-invoke", "br", `{"modelId":"anthropic.claude-opus-5-5"}`, "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			st, h := startWithRules(t)
			sendRaw(t, st, c.body, ":method", "POST", ":path", c.path, ":authority", host, "content-encoding", c.coding)
			must(t, st.CloseSend())
			rec := h.waitRecords(t, 1)[0]
			if rec.Provider != "bedrock" || rec.Model != c.model || rec.ModelUnreadable != c.unreadable {
				t.Fatalf("record: provider %q model %q unreadable %v", rec.Provider, rec.Model, rec.ModelUnreadable)
			}
		})
	}
}
