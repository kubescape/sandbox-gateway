package captureconfig

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/sandbox-gateway/pkg/capture"
)

// cloudFiles writes the cloud config and the credentials and returns their paths.
func cloudFiles(t *testing.T, account, key string) (clusterData, credDir string) {
	t.Helper()
	dir := t.TempDir()
	clusterData = filepath.Join(dir, "clusterData.json")
	write(t, clusterData, `{"clusterName":"c-1","accountID":"from-cluster-data","namespace":"kubescape"}`)
	credDir = filepath.Join(dir, "credentials")
	if err := os.Mkdir(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if account != "" {
		write(t, filepath.Join(credDir, "account"), account+"\n")
	}
	if key != "" {
		write(t, filepath.Join(credDir, "accessKey"), key+"\n")
	}
	return clusterData, credDir
}

func write(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSourceRequest(t *testing.T) {
	var got atomic.Pointer[http.Request]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	clusterData, credDir := cloudFiles(t, "acct-1", "key-1")
	s := Source{BaseURL: srv.URL + "/base/", ClusterDataPath: clusterData, CredentialsDir: credDir}
	if _, err := s.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := got.Load()
	if r.Method != http.MethodGet || r.URL.Path != "/base/cloud/v1/aiSandbox/config" {
		t.Errorf("request %s %s", r.Method, r.URL.Path)
	}
	if q := r.URL.Query(); q.Get("customerGUID") != "acct-1" || q.Get("clusterName") != "c-1" {
		t.Errorf("query %v: the credentials' account must win over clusterData's", q)
	}
	if k := r.Header.Get("X-API-KEY"); k != "key-1" {
		t.Errorf("X-API-KEY %q", k)
	}
	// A rotated key is read on the next fetch.
	write(t, filepath.Join(credDir, "accessKey"), "key-2")
	if _, err := s.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	if k := got.Load().Header.Get("X-API-KEY"); k != "key-2" {
		t.Errorf("rotated X-API-KEY %q", k)
	}
	// With no account file, clusterData's accountID is used.
	if err := os.Remove(filepath.Join(credDir, "account")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a := got.Load().URL.Query().Get("customerGUID"); a != "from-cluster-data" {
		t.Errorf("fallback account %q", a)
	}
}

func TestSourceRefusesNoAccount(t *testing.T) {
	dir := t.TempDir()
	clusterData := filepath.Join(dir, "clusterData.json")
	write(t, clusterData, `{"clusterName":"c-1"}`)
	s := Source{BaseURL: "http://127.0.0.1:1", ClusterDataPath: clusterData, CredentialsDir: dir}
	if _, err := s.Fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "no account") {
		t.Fatalf("error %v", err)
	}
}

// The access key never follows a redirect.
func TestSourceDoesNotFollowRedirects(t *testing.T) {
	var leaked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked.Store(r.Header.Get("X-API-KEY") != "")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer other.Close()
	srv := httptest.NewServer(http.RedirectHandler(other.URL+"/elsewhere", http.StatusFound))
	defer srv.Close()
	clusterData, credDir := cloudFiles(t, "acct-1", "key-1")
	s := Source{BaseURL: srv.URL, ClusterDataPath: clusterData, CredentialsDir: credDir}
	if _, err := s.Fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "status 302") {
		t.Fatalf("error %v", err)
	}
	if leaked.Load() {
		t.Fatal("the access key followed the redirect")
	}
}

// endpoint is a fake report receiver whose answer the test sets.
type endpoint struct {
	status atomic.Int64
	body   atomic.Pointer[string]
	delay  atomic.Int64 // nanoseconds
	srv    *httptest.Server
}

func newEndpoint(t *testing.T) *endpoint {
	e := &endpoint{}
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if d := time.Duration(e.delay.Load()); d > 0 {
			select {
			case <-time.After(d):
			case <-r.Context().Done():
				return
			}
		}
		w.WriteHeader(int(e.status.Load()))
		_, _ = w.Write([]byte(*e.body.Load()))
	}))
	t.Cleanup(e.srv.Close)
	return e
}

func (e *endpoint) answer(status int, body string, delay time.Duration) {
	e.status.Store(int64(status))
	e.body.Store(&body)
	e.delay.Store(int64(delay))
}

func newPoller(t *testing.T, e *endpoint) *Poller {
	clusterData, credDir := cloudFiles(t, "acct-1", "key-1")
	return &Poller{
		Fetch:   Source{BaseURL: e.srv.URL, ClusterDataPath: clusterData, CredentialsDir: credDir}.Fetch,
		Path:    filepath.Join(t.TempDir(), "capture-config.json"),
		Timeout: 200 * time.Millisecond,
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const goodDoc = `{"protocolVersion":"1.0","enabled":true,"defaultLevel":"headers","rules":[{"host":"anthropic.com","level":"full"}]}`

func TestPollerKeepsTheLastGoodConfig(t *testing.T) {
	e := newEndpoint(t)
	p := newPoller(t, e)
	e.answer(200, goodDoc, 0)
	if err := p.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	good := readFile(t, p.Path)
	c, err := capture.ParseConfig(strings.NewReader(good))
	if err != nil || c.DefaultLevel != capture.LevelHeaders || len(c.Rules) != 1 {
		t.Fatalf("written config %q: %+v %v", good, c, err)
	}

	failures := []struct {
		name, want string
		status     int
		body       string
		delay      time.Duration
	}{
		{"5xx", "status 503", 503, `{"enabled":false}`, 0},
		{"404", "status 404", 404, ``, 0},
		{"timeout", "deadline exceeded", 200, goodDoc, time.Second},
		{"oversized", "over 1048576 bytes", 200, `{"enabled":false,"pad":"` + strings.Repeat("x", MaxBodyBytes) + `"}`, 0},
		{"bad level", "unknown defaultLevel", 200, `{"protocolVersion":"1.0","enabled":true,"defaultLevel":"everything"}`, 0},
		{"wrong protocolVersion major", "protocolVersion", 200, `{"protocolVersion":"2.0","enabled":false}`, 0},
		{"not json", "capture config", 200, `<html>maintenance</html>`, 0},
		{"null", "capture config: null", 200, `null`, 0},
	}
	for i, f := range failures {
		e.answer(f.status, f.body, f.delay)
		start := time.Now()
		if err := p.Tick(context.Background()); err == nil || !strings.Contains(err.Error(), f.want) {
			t.Errorf("%s: error %v, want %q", f.name, err, f.want)
		}
		if f.delay > 0 && time.Since(start) > f.delay {
			t.Errorf("%s: the fetch was not bounded by the timeout", f.name)
		}
		if got := readFile(t, p.Path); got != good {
			t.Errorf("%s: the file changed to %q", f.name, got)
		}
		if n := p.Stats()["failures"].(int64); n != int64(i+1) {
			t.Errorf("%s: %d failures counted", f.name, n)
		}
		if p.Stats()["last_error"] == "" {
			t.Errorf("%s: no last error", f.name)
		}
	}

	// enabled:false is a good config that records nothing.
	e.answer(200, `{"protocolVersion":"1.0","enabled":false,"defaultLevel":"full"}`, 0)
	if err := p.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, p.Path); got != "{}\n" {
		t.Fatalf("disabled config written as %q", got)
	}
	if p.Stats()["last_error"] != "" || p.Stats()["last_success_unix"].(int64) == 0 {
		t.Errorf("stats after a success: %v", p.Stats())
	}
}

func TestPollerAppliesAChangeOnce(t *testing.T) {
	e := newEndpoint(t)
	p := newPoller(t, e)
	same := []string{
		goodDoc,
		// Same config: other key order, spacing, a minor version and fields the gateway does not read.
		`{ "rules":[{"level":"full","host":"anthropic.com"}], "defaultLevel":"headers", "enabled":true, "protocolVersion":"1.4", "tlsOffsets":{"a":1} }`,
		goodDoc,
	}
	for _, doc := range same {
		e.answer(200, doc, 0)
		if err := p.Tick(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if n := p.Stats()["applied"].(int64); n != 1 {
		t.Fatalf("an unchanged config was applied %d times", n)
	}
	info, err := os.Stat(p.Path)
	if err != nil {
		t.Fatal(err)
	}
	e.answer(200, strings.Replace(goodDoc, `"headers"`, `"none"`, 1), 0)
	if err := p.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := p.Stats()["applied"].(int64); n != 2 {
		t.Fatalf("a changed config: applied %d", n)
	}
	after, err := os.Stat(p.Path)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(info, after) {
		t.Fatal("the change was not written as a new file")
	}
	entries, _ := os.ReadDir(filepath.Dir(p.Path))
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
}

func TestPollerRun(t *testing.T) {
	e := newEndpoint(t)
	p := newPoller(t, e)
	p.Interval = 10 * time.Millisecond
	e.answer(500, ``, 0)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	waitFor(t, func() bool { return p.Stats()["failures"].(int64) >= 2 })
	e.answer(200, goodDoc, 0)
	waitFor(t, func() bool { return p.Stats()["applied"].(int64) == 1 })
	cancel()
	<-done
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestCheckURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://report.example.com": true, "http://127.0.0.1:8080": true, "http://localhost:1": true, "http://[::1]:1": true,
		"http://report.example.com": false, "http://10.0.0.1": false, "ftp://report.example.com": false, "report.example.com": false,
		"https://": false, "https:///path": false, "http://": false, "": false,
	} {
		if err := CheckURL(raw); (err == nil) != ok {
			t.Errorf("%s: error %v, want ok %v", raw, err, ok)
		}
	}
	clusterData, credDir := cloudFiles(t, "acct-1", "key-1")
	s := Source{BaseURL: "http://report.example.com", ClusterDataPath: clusterData, CredentialsDir: credDir}
	if _, err := s.Fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "must be https") {
		t.Fatalf("plain http fetch: %v", err)
	}
}

// Errors name the endpoint but not the account or the cluster.
func TestErrorsHideTheQuery(t *testing.T) {
	e := newEndpoint(t)
	p := newPoller(t, e)
	e.srv.Close() // connection refused
	err := p.Tick(context.Background())
	if err == nil {
		t.Fatal("no error")
	}
	for _, msg := range []string{err.Error(), p.Stats()["last_error"].(string)} {
		if !strings.Contains(msg, Endpoint) || strings.Contains(msg, "customerGUID") || strings.Contains(msg, "acct-1") || strings.Contains(msg, "c-1") {
			t.Errorf("error %q", msg)
		}
	}
}

func TestPollerRetriesBeforeTheFirstSuccess(t *testing.T) {
	var calls atomic.Int64
	idle := make(chan time.Duration)
	p := &Poller{
		Path:     filepath.Join(t.TempDir(), "capture-config.json"),
		Log:      slog.New(slog.DiscardHandler),
		Interval: time.Hour, Retry: time.Millisecond,
		Fetch: func(context.Context) ([]byte, error) {
			if calls.Add(1) <= 3 {
				return nil, errors.New("down")
			}
			return []byte(goodDoc), nil
		},
		// Retry waits return at once; the first wait of a full interval means Run is idle.
		sleep: func(ctx context.Context, d time.Duration) bool {
			if d < time.Hour {
				return true
			}
			select {
			case idle <- d:
			case <-ctx.Done():
			}
			<-ctx.Done()
			return false
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	select {
	case <-idle:
	case <-time.After(30 * time.Second):
		t.Fatal("Run never settled on the interval")
	}
	cancel()
	<-done
	// Three failures, one success, and no fetch after it.
	if s := p.Stats(); s["fetches"].(int64) != 4 || s["failures"].(int64) != 3 || s["applied"].(int64) != 1 {
		t.Fatalf("stats %v", s)
	}
}

func TestPollerRewritesAMissingFile(t *testing.T) {
	e := newEndpoint(t)
	p := newPoller(t, e)
	e.answer(200, goodDoc, 0)
	must(t, p.Tick(context.Background()))
	must(t, os.Remove(p.Path))
	must(t, p.Tick(context.Background()))
	if _, err := os.Stat(p.Path); err != nil {
		t.Fatalf("the unchanged config was not written again: %v", err)
	}
}

// A body near the cap full of <, > and & is written unescaped and read back by the Watcher.
func TestNearCapConfigRoundTrips(t *testing.T) {
	e := newEndpoint(t)
	p := newPoller(t, e)
	host := strings.Repeat("&<>", 1000)
	var rules []string
	for len(strings.Join(rules, ",")) < MaxBodyBytes-5000 {
		rules = append(rules, `{"pathContains":"`+host+`","level":"full"}`)
	}
	body := `{"protocolVersion":"1.0","enabled":true,"rules":[` + strings.Join(rules, ",") + `]}`
	if len(body) > MaxBodyBytes {
		t.Fatalf("test body %d bytes", len(body))
	}
	e.answer(200, body, 0)
	must(t, p.Tick(context.Background()))
	w := &Watcher{Path: p.Path, Target: new(atomic.Pointer[capture.Policy])}
	must(t, w.Load())
	if got := w.Target.Load().Level("https", "h", "/x"+host); got != capture.LevelFull {
		t.Fatalf("level %q", got)
	}
}

func TestWriteFileRefusesOverTheReadCap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture-config.json")
	must(t, WriteFile(path, capture.Config{}))
	big := capture.Config{Rules: []capture.Rule{{PathContains: strings.Repeat("x", MaxBodyBytes), Level: capture.LevelFull}}}
	if err := WriteFile(path, big); err == nil {
		t.Fatal("no error")
	}
	if got := readFile(t, path); got != "{}\n" {
		t.Fatalf("file changed to %d bytes", len(got))
	}
}

// The retry wait stays within [Retry, Interval] however many failures come before the first success.
func TestBackoffStaysBounded(t *testing.T) {
	for _, tc := range []struct{ retry, every time.Duration }{
		{5 * time.Second, 5 * time.Minute}, {time.Millisecond, time.Hour}, {time.Nanosecond, 1<<62 + 1}, {time.Minute, time.Second},
	} {
		retry := tc.retry
		var wait time.Duration
		for i := range 200 {
			wait, retry = backoff(retry, tc.every)
			if wait < min(tc.retry, tc.every) || wait > tc.every {
				t.Fatalf("retry %v, every %v: failure %d waits %v", tc.retry, tc.every, i+1, wait)
			}
		}
		if wait != tc.every {
			t.Errorf("retry %v, every %v: settles at %v, want the interval", tc.retry, tc.every, wait)
		}
	}
}

type warnCounter struct{ n *atomic.Int64 }

func (warnCounter) Enabled(context.Context, slog.Level) bool { return true }
func (h warnCounter) Handle(_ context.Context, r slog.Record) error {
	if r.Level >= slog.LevelWarn {
		h.n.Add(1)
	}
	return nil
}
func (h warnCounter) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h warnCounter) WithGroup(string) slog.Handler      { return h }

// A download cut short by shutdown is not logged as a failure.
func TestPollerQuietOnShutdown(t *testing.T) {
	var warns atomic.Int64
	started := make(chan struct{})
	p := &Poller{
		Path: filepath.Join(t.TempDir(), "capture-config.json"),
		Log:  slog.New(warnCounter{&warns}),
		Fetch: func(ctx context.Context) ([]byte, error) {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	<-started
	cancel()
	<-done
	if n := warns.Load(); n != 0 {
		t.Fatalf("%d warnings on shutdown", n)
	}
	if p.Stats()["failures"].(int64) != 1 {
		t.Fatalf("stats %v", p.Stats())
	}
}

// Run's own waits stay within [Retry, Interval] over 100 failures before any success.
func TestRunBackoffStaysBounded(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var waits []time.Duration
	p := &Poller{
		Path: filepath.Join(t.TempDir(), "capture-config.json"), Log: slog.New(slog.DiscardHandler),
		Interval: time.Second, Retry: time.Millisecond,
		Fetch: func(context.Context) ([]byte, error) { return nil, errors.New("down") },
		sleep: func(_ context.Context, d time.Duration) bool {
			waits = append(waits, d)
			return len(waits) < 100
		},
	}
	p.Run(ctx)
	for i, d := range waits {
		if d < time.Millisecond || d > time.Second {
			t.Fatalf("wait %d is %v", i+1, d)
		}
	}
	if len(waits) != 100 || waits[0] != time.Millisecond || waits[99] != time.Second {
		t.Fatalf("%d waits, first %v, last %v", len(waits), waits[0], waits[len(waits)-1])
	}
}
