// Package intermediate gets the node's intermediate CA from the operator's
// signing endpoint and keeps it renewed.
//
// The key is made in memory and never leaves the process: only a CSR is sent.
// A response is installed only when the certificate is for our key, is a CA
// with path length 0, and chains to a root that is in the mounted trust bundle
// and matches the fingerprint the issuer reported.
package intermediate

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kubescape/sandbox-gateway/internal/ca"
)

// Path is the issuer's signing path.
const Path = "/v1/sandbox-gateway/intermediates"

const (
	maxResponseBody = 64 << 10
	maxErrorText    = 256
)

// Config configures a Client. Zero durations take the defaults noted.
type Config struct {
	// URL is the issuer's base URL, https only, e.g. https://operator.kubescape.svc:8446.
	URL string
	// TokenPath is the projected service-account token, read on every request.
	TokenPath string
	// BundlePath is the PEM trust bundle (the trust ConfigMap's ca.crt).
	BundlePath string
	// RotationPath is the trust ConfigMap's rotation.json; empty or missing means no rotation state.
	RotationPath string
	// Node is this pod's spec.nodeName.
	Node      string
	Authority *ca.Authority
	Log       *slog.Logger

	PollEvery      time.Duration // how often the bundle and rotation files are read; 30s
	Timeout        time.Duration // per request; 30s
	MinBackoff     time.Duration // first retry after an error; 2s
	MaxBackoff     time.Duration // retry cap, also caps Retry-After; 5m
	RotationJitter time.Duration // spread of early renewals on a rotation; 30s

	Now  func() time.Time // nil: time.Now
	Rand func() float64   // in [0,1); nil: math/rand
}

// Status is the client's state for debugging.
type Status struct {
	RenewAt         time.Time `json:"renewAt"`
	RetryAt         time.Time `json:"retryAt,omitzero"`
	RootFingerprint string    `json:"rootFingerprint,omitempty"`
	LastError       string    `json:"lastError,omitempty"`
	Failures        int       `json:"failures"`
}

// Client requests and renews the node's intermediate.
type Client struct {
	cfg      Config
	endpoint string
	host     string

	// Owned by Run.
	cur        *x509.Certificate
	key        *ecdsa.PrivateKey
	curRoot    string
	renewAt    time.Time
	retryAt    time.Time
	backoff    time.Duration
	failures   int
	rotationAt time.Time // zero: no early renewal pending
	handledKey string    // trust state already acted on
	trustErr   string    // last trust-file error logged

	mu     sync.Mutex
	status Status
}

// New checks cfg and returns a client; nothing is requested until Run.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("issuer url: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("issuer url %q: must be https://host[:port]", cfg.URL)
	}
	if u.Path != "" && u.Path != "/" {
		return nil, fmt.Errorf("issuer url %q: give the base URL, without a path", cfg.URL)
	}
	switch {
	case cfg.Node == "":
		return nil, errors.New("intermediate: no node name")
	case cfg.TokenPath == "":
		return nil, errors.New("intermediate: no token path")
	case cfg.BundlePath == "":
		return nil, errors.New("intermediate: no trust bundle path")
	case cfg.Authority == nil:
		return nil, errors.New("intermediate: no authority")
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&cfg.PollEvery, 30*time.Second)
	def(&cfg.Timeout, 30*time.Second)
	def(&cfg.MinBackoff, 2*time.Second)
	def(&cfg.MaxBackoff, 5*time.Minute)
	def(&cfg.RotationJitter, 30*time.Second)
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Rand == nil {
		cfg.Rand = mrand.Float64
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	u.Path = Path
	return &Client{cfg: cfg, endpoint: u.String(), host: u.Hostname()}, nil
}

// Status returns the client's state.
func (c *Client) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status
}

// Run gets an intermediate at once, then renews it until ctx ends.
func (c *Client) Run(ctx context.Context) {
	for {
		t := time.NewTimer(c.tick(ctx))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// tick does what is due now and returns how long to wait before the next tick.
func (c *Client) tick(ctx context.Context) time.Duration {
	now := c.cfg.Now()
	c.checkTrust(now)
	early := !c.rotationAt.IsZero() && !now.Before(c.rotationAt)
	due := c.cur == nil || !now.Before(c.renewAt) || early
	if due && !now.Before(c.retryAt) {
		if err := c.renew(ctx); err != nil {
			c.fail(c.cfg.Now(), err)
		} else {
			now = c.cfg.Now()
			// What the trust files say now has been answered; act again only when they change.
			c.handledKey, _, _ = c.trustState(now)
			c.rotationAt = time.Time{}
		}
		c.publish()
	}
	now = c.cfg.Now()
	next := c.renewAt
	if !c.rotationAt.IsZero() && (c.cur == nil || c.rotationAt.Before(next)) {
		next = c.rotationAt
	}
	if c.cur == nil || c.retryAt.After(next) {
		next = c.retryAt
	}
	return min(max(next.Sub(now), 0), c.cfg.PollEvery)
}

// checkTrust schedules an early renewal when the trust files say the issuer would sign from another root.
func (c *Client) checkTrust(now time.Time) {
	if c.cur == nil {
		return
	}
	key, why, err := c.trustState(now)
	if err != nil {
		if err.Error() != c.trustErr {
			c.cfg.Log.Warn("intermediate: cannot read the trust files", "error", err)
		}
		c.trustErr = err.Error()
		return
	}
	c.trustErr = ""
	if key == c.handledKey || why == "" || !c.rotationAt.IsZero() {
		return
	}
	c.rotationAt = now.Add(time.Duration(c.cfg.Rand() * float64(c.cfg.RotationJitter)))
	c.cfg.Log.Info("intermediate: renewing early for a root rotation", "reason", why, "root_fingerprint", c.curRoot, "at", c.rotationAt)
}

// trustState returns a key for the trust files' content and why the current root should be replaced, if it should.
func (c *Client) trustState(now time.Time) (key, why string, err error) {
	trusted, bundleRaw, err := readBundle(c.cfg.BundlePath)
	if err != nil {
		return "", "", err
	}
	var rotRaw []byte
	var rot rotation
	if c.cfg.RotationPath != "" {
		rotRaw, err = os.ReadFile(c.cfg.RotationPath)
		switch {
		case errors.Is(err, os.ErrNotExist):
			rotRaw = nil
		case err != nil:
			return "", "", err
		default:
			if err := json.Unmarshal(rotRaw, &rot); err != nil {
				return "", "", fmt.Errorf("rotation file %s: %w", c.cfg.RotationPath, err)
			}
		}
	}
	passed := rot.windowPassed(now)
	h := sha256.New()
	h.Write(bundleRaw)
	h.Write([]byte{0})
	h.Write(rotRaw)
	h.Write([]byte{0})
	h.Write([]byte(strconv.FormatBool(passed)))
	key = hex.EncodeToString(h.Sum(nil))
	if c.cur == nil {
		return key, "", nil
	}
	return key, rot.replaceReason(c.curRoot, trusted, passed), nil
}

// rotation is the trust ConfigMap's rotation.json.
type rotation struct {
	CurrentRoot string  `json:"currentRoot"`
	NextRoot    *string `json:"nextRoot"`
	WindowEnds  *string `json:"windowEnds"`
	Emergency   bool    `json:"emergency"`
}

func (r rotation) windowPassed(now time.Time) bool {
	if r.NextRoot == nil || r.WindowEnds == nil {
		return false
	}
	ends, err := time.Parse(time.RFC3339, *r.WindowEnds)
	return err == nil && !now.Before(ends)
}

// replaceReason says why an intermediate from root should be replaced now, or "" if it need not be.
func (r rotation) replaceReason(root string, trusted []*x509.Certificate, windowPassed bool) string {
	inBundle := false
	for _, t := range trusted {
		if strings.EqualFold(ca.Fingerprint(t), root) {
			inBundle = true
			break
		}
	}
	switch {
	case !inBundle:
		return "root left the trust bundle"
	case r.CurrentRoot == "":
		return ""
	case windowPassed && !strings.EqualFold(*r.NextRoot, root):
		return "rotation window ended"
	case !strings.EqualFold(r.CurrentRoot, root) && (r.NextRoot == nil || !strings.EqualFold(*r.NextRoot, root)):
		if r.Emergency {
			return "emergency rotation"
		}
		return "root is neither current nor next"
	}
	return ""
}

func (c *Client) fail(now time.Time, err error) {
	c.failures++
	if c.backoff == 0 {
		c.backoff = c.cfg.MinBackoff
	} else {
		c.backoff = min(c.backoff*2, c.cfg.MaxBackoff)
	}
	wait := time.Duration(float64(c.backoff) * (0.8 + 0.4*c.cfg.Rand()))
	// Retry-After is a floor, so repeated 429s still back off and spread out.
	var ra *retryAfterError
	if errors.As(err, &ra) {
		wait = max(wait, ra.after)
	}
	wait = min(wait, c.cfg.MaxBackoff)
	c.retryAt = now.Add(wait)
	c.cfg.Log.Warn("intermediate: request failed", "error", err, "retry_in", wait, "failures", c.failures,
		"current_not_after", c.notAfter())
	c.mu.Lock()
	c.status.LastError = err.Error()
	c.mu.Unlock()
}

func (c *Client) notAfter() time.Time {
	if c.cur == nil {
		return time.Time{}
	}
	return c.cur.NotAfter
}

func (c *Client) publish() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.status.RenewAt, c.status.RetryAt, c.status.RootFingerprint, c.status.Failures = c.renewAt, c.retryAt, c.curRoot, c.failures
	if c.failures == 0 {
		c.status.LastError = ""
	}
}

// renew requests a new intermediate and installs it.
func (c *Client) renew(ctx context.Context) error {
	trusted, _, err := readBundle(c.cfg.BundlePath)
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	resp, err := c.request(ctx, key, trusted)
	if err != nil {
		return err
	}
	now := c.cfg.Now()
	inter, root, err := verify(resp, key, trusted, now)
	if err != nil {
		return err
	}
	c.cfg.Authority.Replace(inter, key, root)
	life := inter.NotAfter.Sub(now)
	c.cur, c.key, c.curRoot = inter, key, ca.Fingerprint(root)
	c.renewAt = now.Add(time.Duration(float64(life) * (0.45 + 0.1*c.cfg.Rand())))
	c.retryAt, c.backoff, c.failures = time.Time{}, 0, 0
	c.cfg.Log.Info("intermediate installed", "serial", inter.SerialNumber.Text(16), "not_after", inter.NotAfter,
		"root_fingerprint", c.curRoot, "renew_at", c.renewAt)
	return nil
}

func (c *Client) request(ctx context.Context, key *ecdsa.PrivateKey, trusted []*x509.Certificate) (response, error) {
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: c.cfg.Node}}, key)
	if err != nil {
		return response{}, err
	}
	body, err := json.Marshal(map[string]string{
		"csr":  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
		"node": c.cfg.Node,
	})
	if err != nil {
		return response{}, err
	}
	token, err := os.ReadFile(c.cfg.TokenPath)
	if err != nil {
		return response{}, fmt.Errorf("token: %w", err)
	}
	tok := strings.TrimSpace(string(token))
	if tok == "" {
		return response{}, fmt.Errorf("token %s is empty", c.cfg.TokenPath)
	}

	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return response{}, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient(trusted).Do(req)
	if err != nil {
		return response{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	if err != nil {
		return response{}, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusTooManyRequests:
		return response{}, &retryAfterError{after: parseRetryAfter(resp.Header.Get("Retry-After"), c.cfg.Now()), text: errorText(raw)}
	default:
		return response{}, &StatusError{Code: resp.StatusCode, Text: errorText(raw)}
	}
	if len(raw) > maxResponseBody {
		return response{}, invalid("body over %d bytes", maxResponseBody)
	}
	var out response
	if err := json.Unmarshal(raw, &out); err != nil {
		return response{}, invalid("body: %v", err)
	}
	return out, nil
}

// httpClient trusts only the bundle's roots, ignores proxy settings and follows no redirect.
func (c *Client) httpClient(trusted []*x509.Certificate) *http.Client {
	pool := x509.NewCertPool()
	for _, t := range trusted {
		pool.AddCert(t)
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: c.host, MinVersion: tls.VersionTLS12,
				VerifyConnection: rootSignedOnly},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// rootSignedOnly refuses a serving certificate not signed by a root itself, so a node intermediate cannot pose as the issuer.
func rootSignedOnly(cs tls.ConnectionState) error {
	for _, chain := range cs.VerifiedChains {
		if len(chain) == 2 {
			return nil
		}
	}
	return errors.New("issuer certificate is not signed directly by a trusted root")
}

// StatusError is a refusal other than 429.
type StatusError struct {
	Code int
	Text string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("issuer answered %d: %s", e.Code, e.Text)
}

type retryAfterError struct {
	after time.Duration
	text  string
}

func (e *retryAfterError) Error() string {
	return fmt.Sprintf("issuer answered 429 (retry after %s): %s", e.after, e.text)
}

// parseRetryAfter reads seconds or an HTTP date; anything else is 0.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if s, err := strconv.Atoi(v); err == nil && s >= 0 {
		return time.Duration(min(s, 1<<31)) * time.Second // no overflow
	}
	if t, err := http.ParseTime(v); err == nil {
		return t.Sub(now)
	}
	return 0
}

func errorText(raw []byte) string {
	s := strings.TrimSpace(strings.ToValidUTF8(string(raw), "?"))
	if len(s) > maxErrorText {
		s = strings.ToValidUTF8(s[:maxErrorText], "") // drop a rune cut in half
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}
