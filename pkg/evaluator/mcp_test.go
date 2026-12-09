package evaluator

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/kubescape/sandbox-gateway/pkg/plugin"
)

// mcpHTTP is the http section the compiler emits for approvedMcpServers with
// one remote server.
const mcpHTTP = `
default: {llm: deny, mcp: deny, other: audit}
rules:
  - name: approvedMcpServers/http-confine
    target: {destClass: [mcp]}
    action: deny
    except:
      - target: {mcp: {server: [mcp.approved.example.com, "*.tools.example.com", 10.0.0.5]}}
    mode: enforce
    origin: http/T1
  - name: approvedMcpServers/http-servers
    target: {mcp: {server: [mcp.approved.example.com, "*.tools.example.com", 10.0.0.5]}}
    action: allow
    mode: enforce
    origin: http/T1
`

const (
	mcpConfine = "approvedMcpServers/http-confine"
	mcpServers = "approvedMcpServers/http-servers"
)

func call(method, id string) plugin.MCPCall { return plugin.MCPCall{Method: method, ID: id} }

func calls(cs ...plugin.MCPCall) *plugin.MCPRequest { return &plugin.MCPRequest{Calls: cs} }

func evaluateMCP(t *testing.T, host string, m *plugin.MCPRequest, unverified bool, sections ...plugin.PolicySection) plugin.Verdict {
	t.Helper()
	method := http.MethodPost
	if m != nil && len(m.Calls) == 0 && !m.Unreadable && !m.Truncated {
		method = http.MethodGet // a stream open has no body
	}
	return New(fakeRegistry{}).Evaluate(context.Background(), plugin.Request{Host: host, Method: method, Path: "/mcp",
		MCP: m, HostUnverified: unverified, Sections: sections})
}

func TestMCPServers(t *testing.T) {
	t.Parallel()
	s := section(t, "uid-m", "enforce", mcpHTTP)
	tools := calls(call("tools/call", "1"))
	allow := want{action: "allow", mode: "enforce", rule: mcpServers}
	deny := want{action: "deny", mode: "enforce", rule: mcpConfine}
	for _, c := range []struct {
		name, host string
		mcp        *plugin.MCPRequest
		want       want
	}{
		{"approved", "mcp.approved.example.com", tools, allow},
		{"approved, port, case and trailing dot", "MCP.Approved.Example.com.:443", tools, allow},
		{"approved, stream open", "mcp.approved.example.com", &plugin.MCPRequest{ProtocolVersion: "2025-06-18"}, allow},
		{"pattern", "a.tools.example.com", tools, allow},
		{"pattern does not match its own domain", "tools.example.com", tools, deny},
		{"IPv4-mapped IPv6 of an approved IP", "[::ffff:10.0.0.5]:443", tools, allow},
		{"another IP", "10.0.0.6", tools, deny},
		{"unapproved", "mcp.other.example.com", tools, deny},
		{"not MCP on an approved host", "mcp.approved.example.com", nil, want{action: "allow", mode: "enforce", rule: "default/other"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := evaluateMCP(t, c.host, c.mcp, false, s)
			check(t, v, c.want)
			if strings.HasPrefix(c.want.rule, "approvedMcpServers/") && v.Origin != "http/T1" {
				t.Errorf("origin %q", v.Origin)
			}
		})
	}
}

// The approved-server check is the deny's exception: in audit the unapproved
// server passes with would_deny, and the approved one does not.
func TestMCPServersAudit(t *testing.T) {
	t.Parallel()
	s := section(t, "uid-m", "audit", strings.ReplaceAll(mcpHTTP, "mode: enforce", "mode: audit"))
	check(t, evaluateMCP(t, "mcp.other.example.com", calls(call("tools/call", "1")), false, s),
		want{action: "deny", mode: "audit", rule: mcpConfine, wouldDeny: true})
	check(t, evaluateMCP(t, "mcp.approved.example.com", calls(call("tools/call", "1")), false, s),
		want{action: "allow", mode: "audit", rule: mcpServers})
}

// With no rule for it, an MCP request falls to the mcp default.
func TestMCPDefault(t *testing.T) {
	t.Parallel()
	s := section(t, "uid-d", "enforce", "default: {llm: allow, mcp: deny, other: allow}\n")
	check(t, evaluateMCP(t, "mcp.unlisted.example.com", calls(call("initialize", "0")), false, s),
		want{action: "deny", mode: "enforce", rule: "default/mcp"})
	check(t, evaluateMCP(t, "mcp.unlisted.example.com", &plugin.MCPRequest{HasSession: true}, false, s),
		want{action: "deny", mode: "enforce", rule: "default/mcp"})
	// Negative control: a request that is not MCP falls to other.
	check(t, evaluateMCP(t, "mcp.unlisted.example.com", nil, false, s), want{action: "allow", mode: "enforce", rule: "default/other"})
	// A JSON-RPC request on a provider host is mcp, never llm.
	check(t, evaluateMCP(t, "api.anthropic.com", calls(call("tools/list", "1")), false, s),
		want{action: "deny", mode: "enforce", rule: "default/mcp"})
	check(t, evaluateMCP(t, "api.anthropic.com", nil, false, s), want{action: "allow", mode: "enforce", rule: "default/llm"})
}

const methodHTTP = `
default: {llm: deny, mcp: deny, other: audit}
rules:
  - name: no-calls
    target: {mcp: {method: [tools/call]}}
    action: deny
    except:
      - target: {mcp: {method: [tools/call, ping]}}
  - name: discovery
    target: {mcp: {server: [mcp.example.com], method: [initialize, tools/list, notifications/initialized]}}
    action: allow
`

// A deny matches a batch when any call does; an allow or an exception only
// when every call does. A method that is not known satisfies a deny only.
func TestMCPMethods(t *testing.T) {
	t.Parallel()
	s := section(t, "uid-x", "enforce", methodHTTP)
	discovery := want{action: "allow", mode: "enforce", rule: "discovery"}
	noCalls := want{action: "deny", mode: "enforce", rule: "no-calls"}
	dflt := want{action: "deny", mode: "enforce", rule: "default/mcp"}
	batch := func(cs ...plugin.MCPCall) *plugin.MCPRequest { return &plugin.MCPRequest{Batch: true, Calls: cs} }
	for _, c := range []struct {
		name string
		mcp  *plugin.MCPRequest
		want want
	}{
		{"allowed method", calls(call("tools/list", "1")), discovery},
		{"every call allowed", batch(call("initialize", "1"), call("notifications/initialized", "")), discovery},
		{"one call not allowed", batch(call("tools/list", "1"), call("resources/read", "2")), dflt},
		{"denied method", calls(call("tools/call", "1")), dflt},
		{"one call denied", batch(call("tools/list", "1"), call("tools/call", "2")), noCalls},
		{"exception needs every call", batch(call("tools/call", "1"), call("resources/read", "2")), noCalls},
		{"exception holds for every call", batch(call("tools/call", "1"), call("ping", "2")), dflt},
		{"method names are exact", calls(call("Tools/List", "1")), dflt},
		{"method names are not patterns", calls(call("tools/list/x", "1")), dflt},
		{"unreadable request", &plugin.MCPRequest{Unreadable: true}, noCalls},
		{"unreadable request with allowed calls", &plugin.MCPRequest{Unreadable: true, Calls: []plugin.MCPCall{call("tools/list", "1")}}, noCalls},
		{"cut batch of allowed calls", &plugin.MCPRequest{Batch: true, Truncated: true, Calls: []plugin.MCPCall{call("tools/list", "1")}}, noCalls},
		{"unreadable call", calls(plugin.MCPCall{Method: "tools/list", ID: "1", Unreadable: true}), noCalls},
		{"responses only", calls(call("", "9")), dflt},
		{"stream open: the server alone decides", &plugin.MCPRequest{ProtocolVersion: "2025-06-18"}, discovery},
	} {
		t.Run(c.name, func(t *testing.T) {
			check(t, evaluateMCP(t, "mcp.example.com", c.mcp, false, s), c.want)
		})
	}
	// Negative control: on another server the allow's server part fails.
	check(t, evaluateMCP(t, "mcp.other.example.com", calls(call("tools/list", "1")), false, s), dflt)
	check(t, evaluateMCP(t, "mcp.other.example.com", &plugin.MCPRequest{}, false, s), dflt)
}

// A method-only target never matches a request with no body.
func TestMCPMethodOnlyTargetSkipsAStreamOpen(t *testing.T) {
	t.Parallel()
	s := section(t, "uid-x", "enforce", `
default: {llm: deny, mcp: allow, other: audit}
rules:
  - name: no-calls
    target: {mcp: {method: [tools/call]}}
    action: deny
`)
	check(t, evaluateMCP(t, "mcp.example.com", &plugin.MCPRequest{}, false, s), want{action: "allow", mode: "enforce", rule: "default/mcp"})
	check(t, evaluateMCP(t, "mcp.example.com", calls(call("tools/call", "1")), false, s), want{action: "deny", mode: "enforce", rule: "no-calls"})
	// Not MCP: the predicate applies and does not match.
	check(t, evaluateMCP(t, "mcp.example.com", nil, false, s), want{action: "allow", mode: "enforce", rule: "default/other"})
}

// A method deny scoped to a server leaves the server's stream open and session close alone.
func TestMCPScopedMethodDenySkipsNoBodyRequests(t *testing.T) {
	t.Parallel()
	s := section(t, "uid-x", "enforce", `
default: {llm: deny, mcp: allow, other: audit}
rules:
  - name: no-calls-here
    target: {mcp: {server: [mcp.example.com], method: [tools/call]}}
    action: deny
  - name: bad-server
    target: {mcp: {server: [mcp.bad.example.com]}}
    action: deny
`)
	allow := want{action: "allow", mode: "enforce", rule: "default/mcp"}
	deny := want{action: "deny", mode: "enforce", rule: "no-calls-here"}
	check(t, evaluateMCP(t, "mcp.example.com", &plugin.MCPRequest{ProtocolVersion: "2025-06-18"}, false, s), allow)
	check(t, evaluateMCP(t, "mcp.example.com", &plugin.MCPRequest{HasSession: true}, false, s), allow)
	check(t, evaluateMCP(t, "mcp.example.com", calls(call("tools/list", "1")), false, s), allow)
	check(t, evaluateMCP(t, "mcp.example.com", calls(call("tools/call", "1")), false, s), deny)
	check(t, evaluateMCP(t, "mcp.example.com", &plugin.MCPRequest{Unreadable: true}, false, s), deny)
	// Negative controls: another server's calls, and a server-only deny, which decides a stream open from the server alone.
	check(t, evaluateMCP(t, "mcp.other.example.com", calls(call("tools/call", "1")), false, s), allow)
	check(t, evaluateMCP(t, "mcp.bad.example.com", &plugin.MCPRequest{ProtocolVersion: "2025-06-18"}, false, s), want{action: "deny", mode: "enforce", rule: "bad-server"})
}

// An unverified host satisfies an mcp.server deny but no allow or exception.
func TestMCPUnverifiedHost(t *testing.T) {
	t.Parallel()
	s := section(t, "uid-m", "enforce", mcpHTTP)
	tools := calls(call("tools/call", "1"))
	check(t, evaluateMCP(t, "mcp.approved.example.com", tools, true, s), want{action: "deny", mode: "enforce", rule: mcpConfine})
	deny := section(t, "uid-n", "enforce", `
default: {llm: deny, mcp: allow, other: audit}
rules:
  - name: bad-server
    target: {mcp: {server: [mcp.bad.example.com]}}
    action: deny
`)
	check(t, evaluateMCP(t, "mcp.bad.example.com", tools, true, deny), want{action: "deny", mode: "enforce", rule: "bad-server"})
	check(t, evaluateMCP(t, "mcp.good.example.com", tools, true, deny), want{action: "allow", mode: "enforce", rule: "default/mcp"})
}

// mcpOnProvider approves api.anthropic.com as an MCP server.
var mcpOnProvider = strings.ReplaceAll(mcpHTTP, "mcp.approved.example.com", "api.anthropic.com")

// With model rules and MCP rules on one pod, an MCP request is judged only by
// MCP rules and a model request only by model rules, whatever the host.
func TestMCPAndModelClassesAreApart(t *testing.T) {
	t.Parallel()
	models := section(t, "uid-models", "enforce", strings.ReplaceAll(designHTTP, "mode: audit", "mode: enforce"))
	e := New(fakeRegistry{})
	run := func(path, body string, m *plugin.MCPRequest, mcp string) plugin.Verdict {
		_, model, has := e.Classify("api.anthropic.com", path, strings.NewReader(body))
		return e.Evaluate(context.Background(), plugin.Request{Host: "api.anthropic.com", Method: "POST", Path: path,
			Model: model, HasModel: has, MCP: m, Sections: []plugin.PolicySection{models, section(t, "uid-mcp", "enforce", mcp)}})
	}
	list := calls(call("tools/list", "1"))
	rpc := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

	check(t, run("/mcp", rpc, list, mcpOnProvider), want{action: "allow", mode: "enforce", rule: mcpServers})
	check(t, run("/mcp", rpc, list, mcpHTTP), want{action: "deny", mode: "enforce", rule: mcpConfine})
	// A request that carries a model is a model request even when MCP is set upstream.
	spoof := &plugin.MCPRequest{ProtocolVersion: "2025-06-18"}
	check(t, run("/v1/messages", `{"model":"claude-opus-5-5"}`, spoof, mcpOnProvider), want{action: "allow", mode: "enforce", rule: "approvedModelProviders/http-models"})
	check(t, run("/v1/messages", `{"model":"gpt-5"}`, spoof, mcpOnProvider), want{action: "deny", mode: "enforce", rule: confine})
}

func TestMCPTargetsMatchNothingOutsideMCP(t *testing.T) {
	t.Parallel()
	for _, doc := range []string{
		"target: {destClass: [mcp]}",
		"target: {mcp: {server: [api.anthropic.com]}}",
		"target: {mcp: {method: [tools/call]}}",
	} {
		s := section(t, "uid-t", "enforce", "default: {llm: allow, mcp: allow, other: allow}\nrules:\n  - name: r\n    action: deny\n    "+doc+"\n")
		check(t, evaluate(t, "api.anthropic.com", "/v1/messages", `{"model":"claude-opus-5-5"}`, s), want{action: "allow", mode: "enforce", rule: "default/llm"})
		check(t, evaluate(t, "example.com", "/", ``, s), want{action: "allow", mode: "enforce", rule: "default/other"})
	}
	// A destClass modelProvider or llm target does not match an MCP request on a provider host.
	for _, doc := range []string{"target: {destClass: [modelProvider]}", "target: {llm: {provider: [anthropic]}}"} {
		s := section(t, "uid-t", "enforce", "default: {llm: allow, mcp: allow, other: allow}\nrules:\n  - name: r\n    action: deny\n    "+doc+"\n")
		check(t, evaluateMCP(t, "api.anthropic.com", calls(call("tools/list", "1")), false, s), want{action: "allow", mode: "enforce", rule: "default/mcp"})
		// Negative control: the model request matches.
		check(t, evaluate(t, "api.anthropic.com", "/v1/messages", `{"model":"claude-opus-5-5"}`, s), want{action: "deny", mode: "enforce", rule: "r"})
	}
}

type rpcAnswer struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Error   struct {
		Code    int               `json:"code"`
		Message string            `json:"message"`
		Data    map[string]string `json:"data"`
	} `json:"error"`
}

func TestMCPDenyResponse(t *testing.T) {
	t.Parallel()
	v := plugin.Verdict{Action: plugin.ActionDeny, Mode: plugin.ModeEnforce, Rule: mcpConfine, Origin: "http/T1"}
	e := New(nil)
	decode := func(t *testing.T, body []byte, out any) {
		t.Helper()
		if err := json.Unmarshal(body, out); err != nil {
			t.Fatalf("%s: %v", body, err)
		}
	}

	status, h, body := e.MCPDenyResponse(*calls(call("tools/call", `"a-1"`)), v)
	var one rpcAnswer
	decode(t, body, &one)
	if status != http.StatusOK || h.Get("Content-Type") != "application/json" || one.JSONRPC != "2.0" || string(one.ID) != `"a-1"` ||
		one.Error.Code != MCPDeniedCode || !strings.Contains(one.Error.Message, mcpConfine) ||
		one.Error.Data["rule"] != mcpConfine || one.Error.Data["origin"] != "http/T1" {
		t.Fatalf("single: %d %v %s", status, h, body)
	}

	status, _, body = e.MCPDenyResponse(plugin.MCPRequest{Batch: true, Calls: []plugin.MCPCall{
		call("tools/call", "1"), call("notifications/progress", ""), call("", "5"), call("ping", "2")}}, v)
	var batch []rpcAnswer
	decode(t, body, &batch)
	if status != http.StatusOK || len(batch) != 2 || string(batch[0].ID) != "1" || string(batch[1].ID) != "2" {
		t.Fatalf("batch: one error per request, none for a notification or a response: %d %s", status, body)
	}

	// The client accepts only an event stream: each error is one event.
	status, h, body = e.MCPDenyResponse(plugin.MCPRequest{EventStream: true, Batch: true, Calls: []plugin.MCPCall{call("tools/call", "1"), call("ping", "2")}}, v)
	events := strings.Split(strings.TrimSuffix(string(body), "\n\n"), "\n\n")
	if status != http.StatusOK || h.Get("Content-Type") != "text/event-stream" || len(events) != 2 {
		t.Fatalf("event stream: %d %v %q", status, h, body)
	}
	for i, ev := range events {
		data, ok := strings.CutPrefix(ev, "event: message\ndata: ")
		decode(t, []byte(data), &one)
		if !ok || string(one.ID) != []string{"1", "2"}[i] || one.Error.Code != MCPDeniedCode {
			t.Fatalf("event %d: %q", i, ev)
		}
	}

	// Nothing to answer, or a call that would go unanswered: 403 and a null id.
	for name, r := range map[string]plugin.MCPRequest{
		"notification":      *calls(call("notifications/initialized", "")),
		"stream open":       {ProtocolVersion: "2025-06-18"},
		"cut batch":         {Batch: true, Truncated: true, Calls: []plugin.MCPCall{call("tools/call", "1")}},
		"unreadable call":   {Batch: true, Calls: []plugin.MCPCall{call("tools/call", "1"), {Method: "tools/call", Unreadable: true}}},
		"id not JSON":       *calls(call("tools/call", "{")),
		"event stream, cut": {EventStream: true, Batch: true, Truncated: true, Calls: []plugin.MCPCall{call("tools/call", "1")}},
		// The processor read one call, but the body holds more: a trailing message, an unfinished batch, a contradicting Mcp-Method.
		"unreadable request":             {Unreadable: true, Calls: []plugin.MCPCall{call("ping", "1")}},
		"unreadable batch, event stream": {EventStream: true, Batch: true, Unreadable: true, Calls: []plugin.MCPCall{call("ping", "1")}},
	} {
		status, h, body := e.MCPDenyResponse(r, v)
		decode(t, body, &one)
		if status != http.StatusForbidden || h.Get("Content-Type") != "application/json" || string(one.ID) != "null" || one.Error.Code != MCPDeniedCode {
			t.Errorf("%s: %d %v %s", name, status, h, body)
		}
	}
}
