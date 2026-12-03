package capture

import (
	"bytes"
	"context"
	"net/http"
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
	h.Set("Authorization", "Bearer sk-secret")
	h.Set("X-Custom-Token", "tok-secret")
	h.Set("Content-Type", "application/json")
	no := false
	tests := []struct {
		name         string
		cfg          Config
		masked, kept []string
	}{
		{"default", Config{ExtraCredentialHeaders: []string{"x-custom-token"}}, []string{"sk-secret", "tok-secret"}, []string{"application/json"}},
		{"known off, extra still masked", Config{MaskKnownCredentialHeaders: &no, ExtraCredentialHeaders: []string{"X-Custom-Token"}},
			[]string{"tok-secret"}, []string{"sk-secret"}},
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
