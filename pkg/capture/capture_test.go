package capture

import (
	"bufio"
	"bytes"
	"context"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/kubescape/sandbox-gateway/pkg/plugin"
)

func TestLevel(t *testing.T) {
	t.Parallel()
	p := NewPolicy(Config{
		DefaultLevel: LevelHeaders,
		Rules: []Rule{
			{Host: "internal.example", Level: LevelNone},
			{Host: "anthropic.com", PathContains: "/v1/messages", Level: LevelFull},
			{Protocol: "http", HostSuffix: ".svc", Level: LevelFull},
			{HostPrefix: "bogus", Level: "everything"},
		},
	}, nil)
	tests := []struct {
		protocol, host, path string
		want                 Level
	}{
		{"https", "api.anthropic.com", "/v1/messages", LevelFull},
		{"https", "API.Anthropic.com", "/v1/messages", LevelFull},
		{"https", "notanthropic.com", "/v1/messages", LevelHeaders},
		{"https", "api.anthropic.com", "/v1/models", LevelHeaders},
		{"https", "a.internal.example", "/", LevelNone},
		{"http", "db.ns.svc", "/", LevelFull},
		{"https", "db.ns.svc", "/", LevelHeaders},
		{"https", "bogus.example", "/", LevelNone},
		{"https", "api.anthropic.com:443", "/v1/messages", LevelFull},
		{"https", "api.anthropic.com.", "/v1/messages", LevelFull},
		{"http", "db.ns.svc.:8080", "/", LevelFull},
	}
	for _, tt := range tests {
		if got := p.Level(tt.protocol, tt.host, tt.path); got != tt.want {
			t.Errorf("Level(%s, %s, %s) = %q, want %q", tt.protocol, tt.host, tt.path, got, tt.want)
		}
	}
	if got := NewPolicy(Config{}, nil).Level("https", "example.com", "/"); got != LevelNone {
		t.Errorf("an empty config records %q", got)
	}
	var none *Policy
	if none.Begin("id", "https", "example.com", "GET", "/", plugin.Workload{}) != nil {
		t.Error("a nil policy began a transaction")
	}
}

func TestMasking(t *testing.T) {
	t.Parallel()
	h := http.Header{}
	h.Set("Authorization", "Bearer fake-token-a")
	h.Set("X-Custom-Token", "fake-token-b")
	h.Set("Content-Type", "application/json")
	no := false
	tests := []struct {
		name         string
		cfg          Config
		masked, kept []string
	}{
		{"default", Config{ExtraCredentialHeaders: []string{"x-custom-token"}}, []string{"fake-token-a", "fake-token-b"}, []string{"application/json"}},
		{"known off, extra still masked", Config{MaskKnownCredentialHeaders: &no, ExtraCredentialHeaders: []string{"X-Custom-Token"}},
			[]string{"fake-token-b"}, []string{"fake-token-a"}},
	}
	for _, tt := range tests {
		tt.cfg.DefaultLevel = LevelHeaders
		r := NewPolicy(tt.cfg, nil).Begin("id", "https", "example.com", "POST", "/", plugin.Workload{})
		r.Headers(Request, "POST /", h)
		tx, _ := r.Finish()
		got := string(tx.Fragments[0].Data)
		for _, s := range tt.masked {
			if strings.Contains(got, s) {
				t.Errorf("%s: %q not masked in %q", tt.name, s, got)
			}
		}
		for _, s := range tt.kept {
			if !strings.Contains(got, s) {
				t.Errorf("%s: %q missing from %q", tt.name, s, got)
			}
		}
	}
	// A mask from the caller replaces the default one.
	r := NewPolicy(Config{DefaultLevel: LevelHeaders}, func(_, v string) string { return "fp:" + v[:2] }).
		Begin("id", "https", "example.com", "POST", "/", plugin.Workload{})
	r.Headers(Request, "POST /", h)
	tx, _ := r.Finish()
	if !strings.Contains(string(tx.Fragments[0].Data), "Authorization: fp:Be\r\n") {
		t.Errorf("caller mask not used: %q", tx.Fragments[0].Data)
	}
}

func TestBodyFragmentsAndCaps(t *testing.T) {
	t.Parallel()
	p := NewPolicy(Config{DefaultLevel: LevelFull, MaxFragmentBytes: 4, MaxTransactionBytes: 10}, nil)
	r := p.Begin("tx-1", "https", "example.com", "POST", "/", plugin.Workload{Pod: "p"})
	r.Headers(Request, "POST /", http.Header{})
	r.Body(Request, []byte("abcdef"), false)
	r.Body(Request, []byte("gh"), true)
	r.Body(Request, []byte("late"), false) // after the end: ignored
	r.Headers(Response, "200", http.Header{})
	r.Body(Response, []byte("0123456789"), true) // over the transaction cap
	tx, ok := r.Finish()
	if !ok || tx.ID != "tx-1" || tx.Workload.Pod != "p" || !tx.Truncated {
		t.Fatalf("transaction %+v", tx)
	}
	type frag struct {
		d    Direction
		part Part
		data string
		eos  bool
	}
	want := []frag{
		{Request, Headers, "POST /\r\n\r\n", false},
		{Request, Body, "abcd", false},
		{Request, Body, "ef", false},
		{Request, Body, "gh", true},
		{Response, Headers, "200\r\n\r\n", false},
		{Response, Body, "01", true},
	}
	if len(tx.Fragments) != len(want) {
		t.Fatalf("%d fragments, want %d: %+v", len(tx.Fragments), len(want), tx.Fragments)
	}
	for i, w := range want {
		f := tx.Fragments[i]
		if f.Direction != w.d || f.Part != w.part || string(f.Data) != w.data || f.EndOfStream != w.eos || f.Sequence != uint32(i) {
			t.Errorf("fragment %d = %+v, want %+v", i, f, w)
		}
	}
}

func TestHeadersLevelRecordsNoBody(t *testing.T) {
	t.Parallel()
	r := NewPolicy(Config{DefaultLevel: LevelHeaders}, nil).Begin("id", "https", "example.com", "POST", "/", plugin.Workload{})
	r.Headers(Request, "POST /", http.Header{})
	r.Body(Request, []byte("secret body"), true)
	tx, _ := r.Finish()
	for _, f := range tx.Fragments {
		if f.Part == Body || bytes.Contains(f.Data, []byte("secret")) {
			t.Errorf("body recorded at level headers: %+v", f)
		}
	}
}

func TestNilRecorder(t *testing.T) {
	t.Parallel()
	var r *Recorder
	r.Headers(Request, "GET /", nil)
	r.Body(Request, []byte("x"), true)
	if _, ok := r.Finish(); ok {
		t.Error("a nil recorder finished a transaction")
	}
}

func TestLogWithNilLogger(t *testing.T) {
	t.Parallel()
	Log{}.Export(context.Background(), Transaction{ID: "x", Fragments: []Fragment{{Data: []byte("a")}}})
}

func TestBeginNormalizesHost(t *testing.T) {
	t.Parallel()
	r := NewPolicy(Config{DefaultLevel: LevelHeaders}, nil).Begin("id", "https", "API.Example.com.:443", "GET", "/", plugin.Workload{})
	if tx, _ := r.Finish(); tx.Host != "api.example.com" {
		t.Errorf("host %q", tx.Host)
	}
}

func TestIPv6HostsMatchUnbracketed(t *testing.T) {
	t.Parallel()
	p := NewPolicy(Config{DefaultLevel: LevelNone, Rules: []Rule{{Host: "2001:db8::1", Level: LevelFull}, {Host: "10.0.0.1", Level: LevelHeaders}}}, nil)
	for host, want := range map[string]Level{
		"[2001:db8::1]": LevelFull, "[2001:DB8:0::1]:443": LevelFull, "[2001:db8::2]": LevelNone,
		"[::ffff:10.0.0.1]:80": LevelHeaders, "10.0.0.1": LevelHeaders,
	} {
		if got := p.Level("https", host, "/"); got != want {
			t.Errorf("%s: level %q, want %q", host, got, want)
		}
	}
	// Rule hosts in any IP spelling match too; a name rule is not rewritten.
	rules := []Rule{{Host: "[2001:db8::1]", Level: LevelNone}, {Host: "2001:DB8:0::2", Level: LevelNone}, {Host: "::ffff:10.0.0.2", Level: LevelNone}, {Host: "Example.ORG", Level: LevelNone}}
	q := NewPolicy(Config{DefaultLevel: LevelFull, Rules: rules}, nil)
	for host, want := range map[string]Level{
		"[2001:db8::1]": LevelNone, "[2001:db8::2]:443": LevelNone, "10.0.0.2": LevelNone, "example.org": LevelNone,
		"[2001:db8::3]": LevelFull, "10.0.0.3": LevelFull,
	} {
		if got := q.Level("https", host, "/"); got != want {
			t.Errorf("rule side, %s: level %q, want %q", host, got, want)
		}
	}
	if rules[0].Host != "[2001:db8::1]" {
		t.Errorf("NewPolicy rewrote the caller's rules: %q", rules[0].Host)
	}
	r := p.Begin("id", "https", "[2001:DB8::1]", "GET", "/", plugin.Workload{})
	if tx, _ := r.Finish(); tx.Host != "2001:db8::1" {
		t.Errorf("host %q", tx.Host)
	}
}

func TestParseConfig(t *testing.T) {
	t.Parallel()
	tests := []struct {
		doc, err string
	}{
		{`{"defaultLevel":"full","rules":[{"host":"a.example","level":"none"}],"maxFragmentBytes":10}`, ""},
		{`{}`, ""},
		{`{"default_level":"full"}`, "unknown field"},
		{`{"rules":[{"host":"a","levle":"full"}]}`, "unknown field"},
		{`{"defaultLevel":"header"}`, "unknown defaultLevel"},
		{`{"rules":[{"host":"a","level":"everything"}]}`, "unknown level"},
		{`{"rules":[{"host":"a"}]}`, "unknown level"},
		{`{"maxTransactionBytes":-1}`, "negative cap"},
		{`not json`, "capture config"},
	}
	for _, tt := range tests {
		_, err := ParseConfig(strings.NewReader(tt.doc))
		switch {
		case tt.err == "" && err != nil:
			t.Errorf("%s: %v", tt.doc, err)
		case tt.err != "" && (err == nil || !strings.Contains(err.Error(), tt.err)):
			t.Errorf("%s: error %v, want %q", tt.doc, err, tt.err)
		}
	}
}

func TestParseDownloaded(t *testing.T) {
	t.Parallel()
	full := Config{DefaultLevel: LevelHeaders, Rules: []Rule{{Host: "anthropic.com", Level: LevelFull}}, MaxFragmentBytes: 10}
	tests := []struct {
		name, doc, err string
		want           Config
	}{
		{"enabled", `{"protocolVersion":"1.0","enabled":true,"defaultLevel":"headers","rules":[{"host":"anthropic.com","level":"full"}],"maxFragmentBytes":10}`, "", full},
		{"unknown fields ignored", `{"protocolVersion":"1.3","enabled":true,"defaultLevel":"headers","rules":[{"host":"anthropic.com","level":"full","weight":2}],"maxFragmentBytes":10,"tlsOffsets":{"x":1},"maxTransactionsPerHour":5,"otelEventsEnabled":true}`, "", full},
		{"no version", `{"enabled":true,"defaultLevel":"headers","rules":[{"host":"anthropic.com","level":"full"}],"maxFragmentBytes":10}`, "", full},
		{"disabled", `{"protocolVersion":"1.0","enabled":false,"defaultLevel":"full"}`, "", Config{}},
		{"enabled missing", `{"protocolVersion":"1.0","defaultLevel":"full"}`, "", Config{}},
		{"bad default level", `{"protocolVersion":"1.0","enabled":true,"defaultLevel":"header"}`, "unknown defaultLevel", Config{}},
		{"bad rule level", `{"protocolVersion":"1.0","enabled":true,"rules":[{"host":"a","level":"all"}]}`, "unknown level", Config{}},
		{"unknown level while disabled", `{"protocolVersion":"1.1","enabled":false,"defaultLevel":"body","rules":[{"host":"a","level":"body"}]}`, "", Config{}},
		{"negative cap", `{"protocolVersion":"1.0","enabled":true,"maxFragmentBytes":-1}`, "negative cap", Config{}},
		{"wrong major", `{"protocolVersion":"2.0","enabled":true,"defaultLevel":"full"}`, "protocolVersion", Config{}},
		{"malformed version", `{"protocolVersion":"v1","enabled":true,"defaultLevel":"full"}`, "protocolVersion", Config{}},
		{"wrong type", `{"protocolVersion":"1.0","enabled":"yes"}`, "capture config", Config{}},
		{"not json", `<html>`, "capture config", Config{}},
		{"null", `null`, "null", Config{}},
	}
	for _, tt := range tests {
		got, err := ParseDownloaded(strings.NewReader(tt.doc))
		switch {
		case tt.err == "" && err != nil:
			t.Errorf("%s: %v", tt.name, err)
		case tt.err != "" && (err == nil || !strings.Contains(err.Error(), tt.err)):
			t.Errorf("%s: error %v, want %q", tt.name, err, tt.err)
		case !reflect.DeepEqual(got, tt.want):
			t.Errorf("%s: got %+v, want %+v", tt.name, got, tt.want)
		}
	}
}

// SUB-10941: header blocks carry standard start lines, so net/http readers parse them.
func TestStartLinesParse(t *testing.T) {
	t.Parallel()
	for status, want := range map[string]string{"200": "HTTP/1.1 200 OK", "101": "HTTP/1.1 101 Switching Protocols", "599": "HTTP/1.1 599", "": "HTTP/1.1 "} {
		if got := StatusLine(status); got != want {
			t.Errorf("StatusLine(%q) = %q, want %q", status, got, want)
		}
	}
	r := NewPolicy(Config{DefaultLevel: LevelHeaders}, nil).
		Begin("id", "https", "bedrock-runtime.us-east-1.amazonaws.com", "POST", "/model/m%3A0/converse", plugin.Workload{})
	r.Headers(Request, RequestLine("POST", "/model/m%3A0/converse"),
		http.Header{"Host": {"bedrock-runtime.us-east-1.amazonaws.com"}, "X-Amz-Security-Token": {"fake"}})
	r.Headers(Response, StatusLine("200"), http.Header{"Content-Type": {"application/json"}})
	tx, _ := r.Finish()
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(tx.Fragments[0].Data)))
	if err != nil {
		t.Fatalf("request block %q: %v", tx.Fragments[0].Data, err)
	}
	if req.Method != "POST" || req.URL.Path != "/model/m:0/converse" || req.Header.Get("X-Amz-Security-Token") != "[masked]" {
		t.Errorf("request parsed as %s %s %v", req.Method, req.URL.Path, req.Header)
	}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(tx.Fragments[1].Data)), nil)
	if err != nil {
		t.Fatalf("response block %q: %v", tx.Fragments[1].Data, err)
	}
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/json" {
		t.Errorf("response parsed as %d %v", resp.StatusCode, resp.Header)
	}
}
