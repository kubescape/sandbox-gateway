package evaluator

import (
	"context"
	"strings"
	"testing"

	"github.com/kubescape/sandbox-gateway/pkg/plugin"
)

func evaluateHost(t *testing.T, host string, unverified bool, sections ...plugin.PolicySection) plugin.Verdict {
	t.Helper()
	e := New(fakeRegistry{})
	body := `{"model":"claude-haiku-5-5"}`
	_, model, has := e.Classify(host, "/v1/messages", strings.NewReader(body))
	return e.Evaluate(context.Background(), plugin.Request{Host: host, Path: "/v1/messages", Model: model, HasModel: has,
		Sections: sections, HostUnverified: unverified})
}

const hostRules = `
default: {llm: allow, mcp: deny, other: deny}
rules:
  - name: r/http-allow-host
    target: {host: [allowed.example.com, ok.corp.example]}
    action: allow
  - name: r/http-deny-host
    target: {host: [denied.example.com]}
    action: deny
  - name: r/http-deny-except
    target: {host: ["*.corp.example"]}
    action: deny
    except:
      - target: {host: [ok.corp.example]}
`

func TestAnUnverifiedHostSatisfiesNoAllowOrException(t *testing.T) {
	s := section(t, "uid-h", "enforce", hostRules)
	for _, c := range []struct {
		host       string
		unverified bool
		want       want
	}{
		// Negative controls: verified, the allow and the exception hold.
		{"allowed.example.com", false, want{action: "allow", mode: "enforce", rule: "r/http-allow-host"}},
		{"ok.corp.example", false, want{action: "allow", mode: "enforce", rule: "r/http-allow-host"}},
		// Unverified: the allow does not apply, the default does.
		{"allowed.example.com", true, want{action: "deny", mode: "enforce", rule: "default/other"}},
		// Unverified: the exception does not lift the deny.
		{"ok.corp.example", true, want{action: "deny", mode: "enforce", rule: "r/http-deny-except"}},
		// A deny on the host still matches.
		{"denied.example.com", true, want{action: "deny", mode: "enforce", rule: "r/http-deny-host"}},
	} {
		check(t, evaluateHost(t, c.host, c.unverified, s), c.want)
	}
}

func TestAnUnverifiedProviderHostGetsNoLLMAllowAndTheStricterDefault(t *testing.T) {
	s := section(t, "uid-d", "enforce", designHTTP)
	// Verified: the approved model on an approved provider is allowed (audit rules, enforce default llm deny).
	check(t, evaluateHost(t, "api.anthropic.com", false, s), want{action: "allow", mode: "audit", rule: models})
	// Unverified: neither the destClass+llm allow nor the confine's llm exception holds.
	v := evaluateHost(t, "api.anthropic.com", true, s)
	if v.Action != "deny" || v.Rule == models {
		t.Fatalf("unverified provider host: %+v", v)
	}
	// The default is the stricter of llm and other.
	lenient := section(t, "uid-l", "enforce", "default: {llm: allow, mcp: deny, other: deny}\n")
	check(t, evaluateHost(t, "api.anthropic.com", false, lenient), want{action: "allow", mode: "enforce", rule: "default/llm"})
	check(t, evaluateHost(t, "api.anthropic.com", true, lenient), want{action: "deny", mode: "enforce", rule: "default/other"})
}
