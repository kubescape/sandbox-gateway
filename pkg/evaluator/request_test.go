package evaluator

import (
	"context"
	"net/http"
	"reflect"
	"slices"
	"testing"

	"github.com/kubescape/sandbox-gateway/pkg/plugin"
)

// blockLogin is the hand-written rule: every destination, POST /login.
const blockLogin = `
default: {llm: allow, mcp: allow, other: allow}
rules:
  - name: block-login
    target: {method: [POST], path: ["/login"]}
    action: deny
    mode: enforce
`

func evaluateHTTP(t *testing.T, method, path string, headers http.Header, sections ...plugin.PolicySection) plugin.Verdict {
	t.Helper()
	return New(fakeRegistry{}).Evaluate(context.Background(), plugin.Request{Host: "app.example.com", Method: method, Path: path,
		Headers: headers, Sections: sections})
}

func TestBlockLogin(t *testing.T) {
	t.Parallel()
	denied := want{action: "deny", mode: "enforce", rule: "block-login"}
	passed := want{action: "allow", mode: "enforce", rule: "default/other"}
	for _, c := range []struct {
		name, method, path string
		want               want
	}{
		{"exact", "POST", "/login", denied},
		{"query", "POST", "/login?next=/home", denied},
		{"fragment", "POST", "/login#x", denied},
		{"trailing slash", "POST", "/login/", denied},
		{"double slash", "POST", "//login", denied},
		{"inner double slash", "POST", "/a//../login", denied},
		{"dot segment", "POST", "/./login", denied},
		{"parent segment", "POST", "/x/../login", denied},
		{"parent above root", "POST", "/../login", denied},
		{"encoded parent", "POST", "/x/%2e%2e/login", denied},
		{"encoded letters", "POST", "/%6Cogin", denied},
		{"encoded slash", "POST", "/x%2F..%2Flogin", denied},
		{"backslash", "POST", `/x\..\login`, denied},
		{"encoded backslash", "POST", "/x%5C..%5Clogin", denied},
		{"path parameter", "POST", "/login;jsessionid=1", denied},
		{"upper case path", "POST", "/LOGIN", denied},
		{"method case", "post", "/login", denied},
		{"bad encoding", "POST", "/log%zzin", denied},
		{"truncated encoding", "POST", "/login%2", denied},
		{"encoded NUL", "POST", "/login%00", denied},
		{"double encoding", "POST", "/%252e%252e/login", denied},
		{"not origin form", "POST", "login", denied},
		{"empty path", "POST", "", denied},
		{"GET", "GET", "/login", passed},
		{"other path", "POST", "/logout", passed},
		{"longer path", "POST", "/login/sso", passed},
		{"prefix of segment", "POST", "/loginx", passed},
		{"encoded slash kept", "POST", "/a%2Flogin", passed},
		{"bad encoding on GET", "GET", "/log%zzin", passed},
	} {
		t.Run(c.name, func(t *testing.T) {
			check(t, evaluateHTTP(t, c.method, c.path, nil, section(t, "uid-l", "enforce", blockLogin)), c.want)
		})
	}
}

// In audit the same rule reports would_deny and lets the request through.
func TestBlockLoginAudit(t *testing.T) {
	t.Parallel()
	s := section(t, "uid-l", "audit", blockLogin[:len(blockLogin)-len("    mode: enforce\n")])
	check(t, evaluateHTTP(t, "POST", "/login", nil, s), want{action: "deny", mode: "audit", rule: "block-login", wouldDeny: true})
	check(t, evaluateHTTP(t, "POST", "/home", nil, s), want{action: "allow", mode: "audit", rule: "default/other"})
}

// An allow or an exception needs every reading of the path, in exact case.
func TestPathAllowIsStrict(t *testing.T) {
	t.Parallel()
	const doc = `
default: {llm: deny, mcp: deny, other: deny}
rules:
  - name: public
    target: {method: [GET], path: ["/public/*"]}
    action: allow
`
	allowed := want{action: "allow", mode: "enforce", rule: "public"}
	denied := want{action: "deny", mode: "enforce", rule: "default/other"}
	for _, c := range []struct {
		name, method, path string
		want               want
	}{
		{"below the prefix", "GET", "/public/a", allowed},
		{"deeper", "GET", "/public/a/b", allowed},
		{"trailing slash", "GET", "/public/a/", allowed},
		{"prefix itself", "GET", "/public", denied},
		{"prefix with slash", "GET", "/public/", denied},
		{"escape by parent", "GET", "/public/../admin", denied},
		{"escape by encoded parent", "GET", "/public/%2E%2E/admin", denied},
		{"unmerged slash escape", "GET", "/public//../admin", denied},
		{"encoded slash escape", "GET", "/public/x%2F..%2F..%2Fadmin", denied},
		{"backslash escape", "GET", `/public/x\..\..\admin`, denied},
		{"param escape", "GET", "/public/..;/admin", denied},
		{"case", "GET", "/PUBLIC/a", denied},
		{"method case", "get", "/public/a", denied},
		{"other method", "POST", "/public/a", denied},
		{"unreadable", "GET", "/public/%zz", denied},
	} {
		t.Run(c.name, func(t *testing.T) {
			check(t, evaluateHTTP(t, c.method, c.path, nil, section(t, "uid-p", "enforce", doc)), c.want)
		})
	}
}

func TestHeaders(t *testing.T) {
	t.Parallel()
	const doc = `
default: {llm: allow, mcp: allow, other: allow}
rules:
  - name: no-admin-token
    target: {headers: [{name: X-Admin-Token, value: ["*"]}]}
    action: deny
  - name: no-yaml
    target: {path: ["/upload"], headers: [{name: content-type, value: ["application/yaml*"]}]}
    action: deny
    except:
      - target: {headers: [{name: x-ci, value: ["release-*"]}]}
`
	h := func(kv ...string) http.Header {
		out := http.Header{}
		for i := 0; i < len(kv); i += 2 {
			out.Add(kv[i], kv[i+1])
		}
		return out
	}
	passed := want{action: "allow", mode: "enforce", rule: "default/other"}
	for _, c := range []struct {
		name    string
		path    string
		headers http.Header
		want    want
	}{
		{"presence", "/", h("x-admin-token", "1"), want{action: "deny", mode: "enforce", rule: "no-admin-token"}},
		{"presence, empty value", "/", h("X-ADMIN-TOKEN", ""), want{action: "deny", mode: "enforce", rule: "no-admin-token"}},
		{"name case in the map", "/", http.Header{"x-admin-token": {"1"}}, want{action: "deny", mode: "enforce", rule: "no-admin-token"}},
		{"absent", "/", h("x-other", "1"), passed},
		{"value", "/upload", h("Content-Type", "application/yaml"), want{action: "deny", mode: "enforce", rule: "no-yaml"}},
		{"value case", "/upload", h("Content-Type", "Application/YAML; charset=utf-8"), want{action: "deny", mode: "enforce", rule: "no-yaml"}},
		{"second instance", "/upload", h("Content-Type", "text/plain", "Content-Type", "application/yaml"), want{action: "deny", mode: "enforce", rule: "no-yaml"}},
		{"comma list", "/upload", h("Content-Type", "text/plain, application/yaml"), want{action: "deny", mode: "enforce", rule: "no-yaml"}},
		{"other value", "/upload", h("Content-Type", "application/json"), passed},
		{"other path", "/download", h("Content-Type", "application/yaml"), passed},
		{"excepted", "/upload", h("Content-Type", "application/yaml", "X-CI", "release-42"), passed},
		{"exception case", "/upload", h("Content-Type", "application/yaml", "X-CI", "RELEASE-42"), want{action: "deny", mode: "enforce", rule: "no-yaml"}},
		{"exception needs every instance", "/upload", h("Content-Type", "application/yaml", "X-CI", "release-42", "X-CI", "dev"), want{action: "deny", mode: "enforce", rule: "no-yaml"}},
		{"exception comma list", "/upload", h("Content-Type", "application/yaml", "X-CI", "release-42, dev"), passed},
	} {
		t.Run(c.name, func(t *testing.T) {
			check(t, evaluateHTTP(t, "POST", c.path, c.headers, section(t, "uid-h", "enforce", doc)), c.want)
		})
	}
}

// The authority is not a header for the gateway; a host header entry reads it.
func TestHostHeaderEntry(t *testing.T) {
	t.Parallel()
	s := section(t, "uid-host", "enforce", `
default: {llm: allow, mcp: allow, other: allow}
rules:
  - name: no-app
    target: {headers: [{name: Host, value: ["app.*"]}]}
    action: deny
`)
	check(t, evaluateHTTP(t, "GET", "/", nil, s), want{action: "deny", mode: "enforce", rule: "no-app"})
}

func TestReadPath(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		raw  string
		want []string
	}{
		{"/", []string{"/"}},
		{"/a/b/", []string{"/a/b"}},
		{"/a//b", []string{"/a//b", "/a/b"}},
		{"/a/./b/../c", []string{"/a/c"}},
		{"/a%2Fb", []string{"/a%2Fb", "/a/b"}},
		{"/a;x/b", []string{"/a;x/b", "/a/b"}},
		{"/%41", []string{"/A"}},
		{"/a%25", nil},
		{"/a%", nil},
		{"/a%0a", nil},
		{"/a\x01", nil},
		{"*", nil},
	} {
		if got := readPath(c.raw); !reflect.DeepEqual(got, c.want) {
			t.Errorf("readPath(%q) = %q, want %q", c.raw, got, c.want)
		}
	}
}

func TestMatchPath(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		pattern, path string
		fold, want    bool
	}{
		{"/", "/", false, true},
		{"/", "/a", false, false},
		{"/*", "/a", false, true},
		{"/*", "/", false, false},
		{"/api/*", "/api/v1/x", false, true},
		{"/api/*", "/api", false, false},
		{"/api/*", "/apix/v1", false, false},
		{"/api/*/", "/api/v1", false, true},
		{"/v1/*/chat", "/v1/m/chat", false, true},
		{"/v1/*/chat", "/v1/a/b/chat", false, false},
		{"/v1/m*", "/v1/model", false, true},
		{"/v1/m*", "/v1/model/x", false, false},
		{"/Login", "/login", false, false},
		{"/Login", "/login", true, true},
		{"/a/./b/", "/a/b", false, true},
		{"login", "/login", false, false},
	} {
		if got := matchPath(c.pattern, c.path, c.fold); got != c.want {
			t.Errorf("matchPath(%q, %q, %v) = %v, want %v", c.pattern, c.path, c.fold, got, c.want)
		}
	}
}

// A pattern is decoded as the request path is, so an encoded pattern matches the same URL through readPath. A deny
// needs any reading to match, an allow every reading.
func TestEncodedPathPattern(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		pattern, raw       string
		wantAny, wantEvery bool
	}{
		{"/monthly%20report", "/monthly%20report", true, true},
		{"/monthly%20report", "/monthly report", true, true},
		{"/monthly report", "/monthly%20report", true, true},
		{"/Monthly%20Report", "/monthly%20report", false, false},
		{"/%7Euser/*", "/~user/x", true, true},
		// An encoded slash is kept literal in a pattern; the request also reads as a separator, so only a deny matches.
		{"/a%2Fb", "/a%2fb", true, false},
		{"/a%2fb", "/a%2Fb", true, false},
		{"/a%2Fb", "/a/b", false, false},
		{"/bad%zz", "/bad%zz", false, false}, // a pattern that cannot be decoded matches nothing
	} {
		readings := readPath(c.raw)
		match := func(p string) bool { return matchPath(c.pattern, p, false) }
		gotAny := slices.ContainsFunc(readings, match)
		gotEvery := len(readings) > 0 && !slices.ContainsFunc(readings, func(p string) bool { return !match(p) })
		if gotAny != c.wantAny || gotEvery != c.wantEvery {
			t.Errorf("pattern %q, path %q (readings %q): any %v every %v, want %v %v", c.pattern, c.raw, readings, gotAny, gotEvery, c.wantAny, c.wantEvery)
		}
	}
	// A deny folds case after decoding, so the literal %2F reading still matches in another case.
	if !matchPath("/A%2fB", "/a%2Fb", true) {
		t.Error("a deny pattern with an encoded slash in another case did not match")
	}
}
