package captureconfig

import (
	"context"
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
	if got := readFile(t, p.Path); got != `{}` {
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
