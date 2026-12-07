// Package captureconfig downloads the capture config (Poller) and reloads it in the processor (Watcher).
package captureconfig

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kubescape/sandbox-gateway/pkg/capture"
)

// Endpoint is the config path under the report receiver's base URL.
const Endpoint = "/cloud/v1/aiSandbox/config"

// Defaults for the download.
const (
	DefaultInterval = 5 * time.Minute
	DefaultTimeout  = 20 * time.Second
	DefaultRetry    = 5 * time.Second // first retry before any success; doubles up to the interval
	MaxBodyBytes    = 1 << 20
)

// CheckURL refuses a report receiver URL that would send the access key in cleartext.
func CheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("report receiver URL: %w", err)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("report receiver URL %q: no host", raw)
	}
	if u.Scheme == "https" || (u.Scheme == "http" && isLoopback(u.Hostname())) {
		return nil
	}
	return fmt.Errorf("report receiver URL %s: must be https (plain http only to loopback)", u.Redacted())
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// Source fetches the capture config; the cloud config and secret are read on every fetch.
type Source struct {
	BaseURL         string // the report receiver's base URL
	ClusterDataPath string // the cloud config's clusterData.json
	CredentialsDir  string // the cloud secret, with files account and accessKey
	Client          *http.Client
}

// Fetch does one GET and returns the body.
func (s Source) Fetch(ctx context.Context) ([]byte, error) {
	cluster, account, err := readClusterData(s.ClusterDataPath)
	if err != nil {
		return nil, err
	}
	if a := readSecret(s.CredentialsDir, "account"); a != "" {
		account = a
	}
	if account == "" {
		return nil, errors.New("no account in the cloud config or the credentials")
	}
	if err := CheckURL(s.BaseURL); err != nil {
		return nil, err
	}
	u, err := url.Parse(s.BaseURL)
	if err != nil {
		return nil, err
	}
	u = u.JoinPath(Endpoint)
	endpoint := u.Redacted() // for errors, without the query
	q := url.Values{"customerGUID": {account}}
	if cluster != "" {
		q.Set("clusterName", cluster)
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	if key := readSecret(s.CredentialsDir, "accessKey"); key != "" {
		req.Header.Set("X-API-KEY", key)
	}
	var c http.Client
	if s.Client != nil {
		c = *s.Client
	}
	// Redirects are not followed, so the access key goes to this endpoint only.
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error // its message holds the full URL, query included
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("GET %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: status %d", endpoint, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read the config: %w", err)
	}
	if len(body) > MaxBodyBytes {
		return nil, fmt.Errorf("config over %d bytes", MaxBodyBytes)
	}
	return body, nil
}

func readClusterData(path string) (cluster, account string, err error) {
	b, err := os.ReadFile(path) //nolint:gosec // an operator-given path
	if err != nil {
		return "", "", fmt.Errorf("cloud config: %w", err)
	}
	var d struct {
		ClusterName string `json:"clusterName"`
		AccountID   string `json:"accountID"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return "", "", fmt.Errorf("cloud config: %w", err)
	}
	return d.ClusterName, d.AccountID, nil
}

func readSecret(dir, name string) string {
	b, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // an operator-given path
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// Poller downloads the capture config on an interval and writes it to Path
// when it changes. On any failure the file keeps the last good config.
type Poller struct {
	Fetch    func(context.Context) ([]byte, error)
	Path     string
	Interval time.Duration // 0 is DefaultInterval
	Timeout  time.Duration // per fetch; 0 is DefaultTimeout
	Retry    time.Duration // first retry before any success; 0 is DefaultRetry
	Log      *slog.Logger

	last                       *capture.Config
	fetches, failures, applied atomic.Int64
	lastSuccess                atomic.Int64 // unix seconds; 0 before the first
	lastErr                    lastError
	sleep                      func(context.Context, time.Duration) bool // tests only; nil waits on a timer
}

// Run fetches at once, retries with backoff until the first success, then fetches every Interval.
func (p *Poller) Run(ctx context.Context) {
	every := cmp.Or(max(p.Interval, 0), DefaultInterval)
	retry := cmp.Or(max(p.Retry, 0), DefaultRetry)
	for {
		if err := p.Tick(ctx); err != nil && ctx.Err() == nil { // not on shutdown
			logger(p.Log).Warn("capture config download failed; keeping the last good config", "error", err)
		}
		wait := every
		if p.lastSuccess.Load() == 0 {
			wait, retry = backoff(retry, every)
		}
		wake := p.sleep
		if wake == nil {
			wake = sleep
		}
		if !wake(ctx, wait) {
			return
		}
	}
}

// sleep waits d and reports false if ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// backoff is the wait after a failure before any success, and the next retry; both stay within [retry, every].
func backoff(retry, every time.Duration) (wait, next time.Duration) {
	if retry < every/2 {
		return retry, retry * 2
	}
	return min(retry, every), every
}

// Tick runs one fetch, parse and write. It is not safe for concurrent use.
func (p *Poller) Tick(ctx context.Context) error {
	err := p.tick(ctx)
	p.fetches.Add(1)
	p.lastErr.set(err)
	if err != nil {
		p.failures.Add(1)
		return err
	}
	p.lastSuccess.Store(time.Now().Unix())
	return nil
}

func (p *Poller) tick(ctx context.Context) error {
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	body, err := p.Fetch(ctx)
	if err != nil {
		return err
	}
	c, err := capture.ParseDownloaded(bytes.NewReader(body))
	if err != nil {
		return err
	}
	if p.last != nil && reflect.DeepEqual(*p.last, c) {
		if _, err := os.Stat(p.Path); err == nil {
			return nil
		} // else the file went away: write it again
	}
	if err := WriteFile(p.Path, c); err != nil {
		return err
	}
	p.last = &c
	p.applied.Add(1)
	logger(p.Log).Info("capture config applied", "path", p.Path, "default_level", c.DefaultLevel, "rules", len(c.Rules))
	return nil
}

// Stats is the poller's state for the debug server.
func (p *Poller) Stats() map[string]any {
	return map[string]any{
		"fetches": p.fetches.Load(), "failures": p.failures.Load(), "applied": p.applied.Load(),
		"last_success_unix": p.lastSuccess.Load(), "last_error": p.lastErr.get(),
	}
}

// lastError is the last error seen, empty after a success; safe for concurrent use.
type lastError struct {
	mu sync.Mutex
	s  string
}

// set records err and reports whether it differs from the one before.
func (l *lastError) set(err error) bool {
	s := ""
	if err != nil {
		s = err.Error()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	changed := s != l.s
	l.s = s
	return changed
}

func (l *lastError) get() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.s
}

func logger(l *slog.Logger) *slog.Logger {
	if l == nil {
		return slog.Default()
	}
	return l
}
