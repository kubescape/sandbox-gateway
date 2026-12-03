package intermediate

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kubescape/sandbox-gateway/internal/ca"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

const leafTTL = time.Hour

type env struct {
	t                          *testing.T
	dir                        string
	tokenPath, bundle, rotPath string
	clk                        *fakeClock
	auth                       *ca.Authority
	rootA                      caPair
	iss                        *fakeIssuer
	c                          *Client
	rand                       float64
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	e := &env{
		t: t, dir: dir, clk: &fakeClock{t: time.Now().Truncate(time.Second)}, rand: 0.5,
		tokenPath: filepath.Join(dir, "token"), bundle: filepath.Join(dir, "ca.crt"), rotPath: filepath.Join(dir, "rotation.json"),
	}
	e.rootA = newRoot(t, "root A")
	e.auth = ca.NewAuthority(leafTTL, e.clk.Now)
	e.iss = newFakeIssuer(t, e.rootA, e.rootA, e.clk.Now)
	e.writeToken("token-1")
	e.writeBundle(e.rootA)
	e.writeRotation(rotation{CurrentRoot: ca.Fingerprint(e.rootA.cert)})
	c, err := New(Config{
		URL: e.iss.srv.URL, TokenPath: e.tokenPath, BundlePath: e.bundle, RotationPath: e.rotPath,
		Node: "node-a", Authority: e.auth, Now: e.clk.Now, Rand: func() float64 { return e.rand },
	})
	if err != nil {
		t.Fatal(err)
	}
	e.c = c
	return e
}

func (e *env) write(path string, b []byte) {
	e.t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) writeToken(s string) { e.write(e.tokenPath, []byte(s+"\n")) }

func (e *env) writeBundle(roots ...caPair) {
	var b []byte
	for _, r := range roots {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.cert.Raw})...)
	}
	e.write(e.bundle, b)
}

func (e *env) writeRotation(r rotation) {
	b, err := json.Marshal(r)
	if err != nil {
		e.t.Fatal(err)
	}
	e.write(e.rotPath, b)
}

func (e *env) tick() time.Duration { return e.c.tick(context.Background()) }

func (e *env) rootFP() string { return e.auth.State().RootFingerprint }

func fp(p caPair) string { return ca.Fingerprint(p.cert) }

func strp(s string) *string { return &s }

func TestHappyPath(t *testing.T) {
	e := newEnv(t)
	wait := e.tick()
	if got := e.rootFP(); got != fp(e.rootA) {
		t.Fatalf("root fingerprint %q, want %q", got, fp(e.rootA))
	}
	st := e.auth.State()
	if !st.CanDecrypt {
		t.Fatal("cannot decrypt after install")
	}
	if wait != 30*time.Second {
		t.Fatalf("next tick in %s, want the poll interval", wait)
	}
	if e.iss.tokens[0] != "token-1" || e.iss.nodes[0] != "node-a" {
		t.Fatalf("issuer saw token %q node %q", e.iss.tokens[0], e.iss.nodes[0])
	}
	if e.iss.csrKeys[0].Curve != elliptic.P256() || !e.iss.csrKeys[0].Equal(e.c.key.Public()) {
		t.Fatal("CSR is not for the client's P-256 key")
	}

	// A leaf minted now verifies to root A through the installed intermediate.
	leaf, err := e.auth.Leaf("api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	var certs []*x509.Certificate
	for rest := leaf.CertPEM; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, c)
	}
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(e.rootA.cert)
	inters.AddCert(certs[1])
	if _, err := certs[0].Verify(x509.VerifyOptions{DNSName: "api.example.com", Roots: roots, Intermediates: inters, CurrentTime: e.clk.Now()}); err != nil {
		t.Fatalf("leaf does not verify to root A: %v", err)
	}
}

func TestRefusals(t *testing.T) {
	for _, code := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusServiceUnavailable, http.StatusInternalServerError} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			e := newEnv(t)
			e.iss.set(func(f *fakeIssuer) { f.status = code })
			if wait := e.tick(); wait != 2*time.Second {
				t.Fatalf("first retry in %s, want 2s", wait)
			}
			var se *StatusError
			if err := e.c.renew(context.Background()); !errors.As(err, &se) || se.Code != code {
				t.Fatalf("error %v, want status %d", err, code)
			}
			if e.auth.State().RootFingerprint != "" {
				t.Fatal("an intermediate was installed from a refusal")
			}
			if !strings.Contains(e.c.Status().LastError, "refused by the fake") {
				t.Fatalf("status error %q", e.c.Status().LastError)
			}
		})
	}
}

func TestBackoffIsExponentialAndCapped(t *testing.T) {
	e := newEnv(t)
	e.iss.set(func(f *fakeIssuer) { f.status = http.StatusServiceUnavailable })
	want := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second, 64 * time.Second, 128 * time.Second, 256 * time.Second, 5 * time.Minute, 5 * time.Minute}
	for i, w := range want {
		before := e.iss.requests()
		got := e.c.retryAt.Sub(e.clk.Now())
		if i > 0 {
			// Not before the retry time.
			e.clk.Advance(got - time.Millisecond)
			e.tick()
			if e.iss.requests() != before {
				t.Fatalf("step %d: retried before the backoff ended", i)
			}
			e.clk.Advance(time.Millisecond)
		}
		e.tick()
		if e.iss.requests() != before+1 {
			t.Fatalf("step %d: %d requests, want %d", i, e.iss.requests(), before+1)
		}
		if got := e.c.retryAt.Sub(e.clk.Now()); got != w {
			t.Fatalf("step %d: retry in %s, want %s", i, got, w)
		}
	}
	if e.c.backoff != 5*time.Minute {
		t.Fatalf("backoff grew to %s past the cap", e.c.backoff)
	}
	// Success resets it.
	e.iss.set(func(f *fakeIssuer) { f.status = 0 })
	e.clk.Advance(5 * time.Minute)
	e.tick()
	if e.rootFP() == "" || e.c.backoff != 0 || e.c.Status().Failures != 0 || e.c.Status().LastError != "" {
		t.Fatalf("not reset after success: backoff %s status %+v", e.c.backoff, e.c.Status())
	}
}

func TestRetryAfterIsHonoured(t *testing.T) {
	e := newEnv(t)
	e.iss.set(func(f *fakeIssuer) { f.status, f.retryAfter = http.StatusTooManyRequests, "7" })
	if wait := e.tick(); wait != 7*time.Second {
		t.Fatalf("next tick in %s, want 7s", wait)
	}
	e.iss.set(func(f *fakeIssuer) { f.status = 0 })
	e.clk.Advance(6 * time.Second)
	e.tick()
	if e.iss.requests() != 1 {
		t.Fatal("asked again before Retry-After")
	}
	e.clk.Advance(time.Second)
	e.tick()
	if e.iss.requests() != 2 || e.rootFP() != fp(e.rootA) {
		t.Fatalf("not installed after Retry-After: %d requests", e.iss.requests())
	}

	// No Retry-After: the backoff applies.
	e2 := newEnv(t)
	e2.iss.set(func(f *fakeIssuer) { f.status = http.StatusTooManyRequests })
	if wait := e2.tick(); wait != 2*time.Second {
		t.Fatalf("429 without Retry-After: next tick in %s, want the 2s backoff", wait)
	}
	// A huge one is capped.
	e3 := newEnv(t)
	e3.iss.set(func(f *fakeIssuer) { f.status, f.retryAfter = http.StatusTooManyRequests, "86400" })
	e3.tick()
	if got := e3.c.retryAt.Sub(e3.clk.Now()); got != 5*time.Minute {
		t.Fatalf("Retry-After 86400 waits %s, want the 5m cap", got)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	for v, want := range map[string]time.Duration{
		"3": 3 * time.Second, " 30 ": 30 * time.Second, "": 0, "soon": 0, "-4": 0,
		now.Add(90 * time.Second).Format(http.TimeFormat): 90 * time.Second,
	} {
		if got := parseRetryAfter(v, now); got != want {
			t.Errorf("parseRetryAfter(%q) = %s, want %s", v, got, want)
		}
	}
}

func TestRejectsBadResponses(t *testing.T) {
	cases := map[string]func(e *env, f *fakeIssuer){
		"wrong key": func(_ *env, f *fakeIssuer) {
			other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			f.signPub = other.Public()
		},
		"not a CA": func(_ *env, f *fakeIssuer) {
			// Basic constraints with cA false and path length 0, so only the CA flag is wrong.
			f.tamper = func(c *x509.Certificate) {
				c.IsCA, c.BasicConstraintsValid, c.MaxPathLenZero = false, false, false
				v, err := asn1.Marshal(struct {
					IsCA       bool `asn1:"optional"`
					MaxPathLen int  `asn1:"optional,default:-1"`
				}{false, 0})
				if err != nil {
					panic(err)
				}
				c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: v}}
			}
		},
		"path length 1": func(_ *env, f *fakeIssuer) {
			f.tamper = func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = 1, false }
		},
		"no path length": func(_ *env, f *fakeIssuer) {
			f.tamper = func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = -1, false }
		},
		"may not sign certificates": func(_ *env, f *fakeIssuer) {
			f.tamper = func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature }
		},
		"wrong root fingerprint": func(_ *env, f *fakeIssuer) {
			f.reportFP = strings.Repeat("ab", 32)
		},
		"root not in bundle": func(e *env, f *fakeIssuer) {
			f.signer = newRoot(e.t, "untrusted root")
		},
		"not signed by the root": func(e *env, f *fakeIssuer) {
			other := newRoot(e.t, "other root")
			f.signWith = &other
		},
		"already expired": func(_ *env, f *fakeIssuer) {
			f.tamper = func(c *x509.Certificate) { c.NotAfter = c.NotBefore.Add(time.Minute) }
		},
	}
	// Each case is refused by its own check.
	reasons := map[string]string{
		"wrong key": "not for our key", "not a CA": "not a CA", "path length 1": "path length 0", "no path length": "path length 0",
		"may not sign certificates": "may not sign", "wrong root fingerprint": "response says", "root not in bundle": "not in the trust bundle",
		"not signed by the root": "does not chain", "already expired": "does not chain",
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.iss.set(func(f *fakeIssuer) { setup(e, f) })
			err := e.c.renew(context.Background())
			if !errors.Is(err, ErrInvalidResponse) || !strings.Contains(err.Error(), reasons[name]) {
				t.Fatalf("error %v, want ErrInvalidResponse with %q", err, reasons[name])
			}
			if e.rootFP() != "" || e.c.cur != nil {
				t.Fatal("a refused response was installed")
			}
			// The same issuer, untampered, is accepted.
			e.iss.set(func(f *fakeIssuer) {
				f.tamper, f.signPub, f.signWith, f.reportFP, f.signer = nil, nil, nil, "", e.rootA
			})
			if err := e.c.renew(context.Background()); err != nil {
				t.Fatalf("control: %v", err)
			}
		})
	}
}

func TestUntrustedIssuerGetsNoToken(t *testing.T) {
	e := newEnv(t)
	e.writeBundle(newRoot(t, "some other root"))
	if err := e.c.renew(context.Background()); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("error %v, want a TLS verification failure", err)
	}
	if e.iss.requests() != 0 {
		t.Fatal("the token reached an issuer the bundle does not trust")
	}
}

func TestRenewsAtHalfLife(t *testing.T) {
	e := newEnv(t)
	e.tick()
	start := e.clk.Now()
	first := e.c.cur
	replaced := e.auth.Replaced()
	if got := e.c.renewAt.Sub(start); got != 12*time.Hour {
		t.Fatalf("renew in %s, want 12h", got)
	}
	var at time.Time
	for e.iss.requests() == 1 {
		at = e.clk.Now()
		e.clk.Advance(max(e.tick(), time.Millisecond))
	}
	if renewedAt := at.Sub(start); renewedAt < 12*time.Hour || renewedAt > 12*time.Hour+time.Second {
		t.Fatalf("renewed after %s, want 12h", renewedAt)
	}
	select {
	case <-replaced:
	default:
		t.Fatal("authority not replaced")
	}
	if e.c.cur.Equal(first) {
		t.Fatal("same intermediate after renewal")
	}

	// Jitter stays within 45%..55% of the life.
	for _, r := range []float64{0, 0.999} {
		e := newEnv(t)
		e.rand = r
		e.tick()
		frac := float64(e.c.renewAt.Sub(e.clk.Now())) / float64(24*time.Hour)
		if frac < 0.45 || frac > 0.55 {
			t.Fatalf("rand %v renews at %.3f of the life", r, frac)
		}
	}
}

func TestKeepsCurrentUntilItExpires(t *testing.T) {
	e := newEnv(t)
	e.tick()
	first := e.c.cur
	e.iss.set(func(f *fakeIssuer) { f.status = http.StatusServiceUnavailable })
	notAfter := first.NotAfter
	for e.clk.Now().Before(notAfter.Add(-leafTTL - time.Minute)) {
		e.clk.Advance(e.tick())
		if !e.auth.State().CanDecrypt {
			t.Fatalf("canDecrypt false at %s before expiry", notAfter.Sub(e.clk.Now()))
		}
	}
	if e.iss.requests() < 5 {
		t.Fatalf("only %d requests while failing", e.iss.requests())
	}
	if !e.c.cur.Equal(first) || e.rootFP() != fp(e.rootA) {
		t.Fatal("current intermediate dropped while renewals fail")
	}
	e.clk.Advance(notAfter.Sub(e.clk.Now()) - leafTTL + time.Second)
	if e.auth.State().CanDecrypt {
		t.Fatal("canDecrypt still true with less than one leaf lifetime left")
	}
	e.iss.set(func(f *fakeIssuer) { f.status = 0 })
	e.clk.Advance(5 * time.Minute)
	e.tick()
	if !e.auth.State().CanDecrypt {
		t.Fatal("canDecrypt false after a renewal arrived")
	}
}

func TestReadsTheTokenEachTime(t *testing.T) {
	e := newEnv(t)
	e.tick()
	e.writeToken("token-2")
	e.clk.Advance(13 * time.Hour)
	e.tick()
	if got := e.iss.tokens; len(got) != 2 || got[0] != "token-1" || got[1] != "token-2" {
		t.Fatalf("issuer saw tokens %q", got)
	}
	e.writeToken("  ")
	e.clk.Advance(13 * time.Hour)
	if err := e.c.renew(context.Background()); err == nil || e.iss.requests() != 2 {
		t.Fatalf("empty token: error %v, %d requests", err, e.iss.requests())
	}
}

func TestRotation(t *testing.T) {
	ticksFor := func(e *env, d time.Duration) {
		end := e.clk.Now().Add(d)
		for e.clk.Now().Before(end) {
			e.clk.Advance(max(e.tick(), time.Second))
		}
	}
	t.Run("planned", func(t *testing.T) {
		e := newEnv(t)
		e.tick()
		rootB := newRoot(t, "root B")
		ticksFor(e, time.Hour)
		if e.iss.requests() != 1 {
			t.Fatal("control: renewed with nothing changed")
		}
		// The window opens: the issuer decides per node, so the client waits.
		e.writeBundle(e.rootA, rootB)
		e.writeRotation(rotation{CurrentRoot: fp(e.rootA), NextRoot: strp(fp(rootB)), WindowEnds: strp(e.clk.Now().Add(90 * 24 * time.Hour).Format(time.RFC3339))})
		ticksFor(e, time.Hour)
		if e.iss.requests() != 1 {
			t.Fatal("renewed early while the window is open")
		}
		// The window ends: B signs.
		e.iss.set(func(f *fakeIssuer) { f.signer = rootB })
		e.writeRotation(rotation{CurrentRoot: fp(rootB)})
		e.tick()
		if !e.c.rotationAt.Equal(e.clk.Now().Add(15 * time.Second)) {
			t.Fatalf("early renewal at %s, want in 15s", e.c.rotationAt.Sub(e.clk.Now()))
		}
		ticksFor(e, 20*time.Second)
		if e.iss.requests() != 2 || e.rootFP() != fp(rootB) {
			t.Fatalf("%d requests, root %s; want a renewal from B", e.iss.requests(), e.rootFP())
		}
		ticksFor(e, time.Hour)
		if e.iss.requests() != 2 {
			t.Fatal("kept renewing after the rotation was answered")
		}
	})
	t.Run("window end passes before the files change", func(t *testing.T) {
		e := newEnv(t)
		e.tick()
		rootB := newRoot(t, "root B")
		e.writeBundle(e.rootA, rootB)
		e.writeRotation(rotation{CurrentRoot: fp(e.rootA), NextRoot: strp(fp(rootB)), WindowEnds: strp(e.clk.Now().Add(10 * time.Minute).Format(time.RFC3339))})
		ticksFor(e, 9*time.Minute)
		if e.iss.requests() != 1 {
			t.Fatal("renewed before the window ended")
		}
		e.iss.set(func(f *fakeIssuer) { f.signer = rootB })
		ticksFor(e, 2*time.Minute)
		if e.iss.requests() != 2 || e.rootFP() != fp(rootB) {
			t.Fatalf("%d requests, root %s; want a renewal from B", e.iss.requests(), e.rootFP())
		}
	})
	t.Run("issuer still on the old root", func(t *testing.T) {
		e := newEnv(t)
		e.tick()
		rootB := newRoot(t, "root B")
		e.writeBundle(e.rootA, rootB)
		e.writeRotation(rotation{CurrentRoot: fp(rootB)})
		ticksFor(e, time.Hour)
		if e.iss.requests() != 2 || e.rootFP() != fp(e.rootA) {
			t.Fatalf("%d requests; want exactly one early try, still on A", e.iss.requests())
		}
	})
	t.Run("emergency", func(t *testing.T) {
		e := newEnv(t)
		e.tick()
		rootC := newRoot(t, "root C")
		// The serving certificate stays on A in the fake, so A stays in the bundle for TLS.
		e.iss.set(func(f *fakeIssuer) { f.signer = rootC })
		e.writeBundle(e.rootA, rootC)
		e.writeRotation(rotation{CurrentRoot: fp(rootC), Emergency: true})
		ticksFor(e, time.Minute)
		if e.rootFP() != fp(rootC) {
			t.Fatalf("root %s after an emergency rotation, want C", e.rootFP())
		}
	})
	t.Run("root leaves the bundle", func(t *testing.T) {
		e := newEnv(t)
		e.tick()
		rootB := newRoot(t, "root B")
		e.writeBundle(rootB)
		e.write(e.rotPath, []byte(`{"currentRoot":""}`))
		e.c.checkTrust(e.clk.Now())
		if e.c.rotationAt.IsZero() {
			t.Fatal("no early renewal when the root left the bundle")
		}
	})
}

func TestReplaceReason(t *testing.T) {
	ra, rb := newRoot(t, "a"), newRoot(t, "b")
	a, b, c := fp(ra), fp(rb), "cc"
	both := []*x509.Certificate{ra.cert, rb.cert}
	cases := []struct {
		name   string
		rot    rotation
		root   string
		bundle []*x509.Certificate
		passed bool
		want   bool
	}{
		{"steady", rotation{CurrentRoot: a}, a, both, false, false},
		{"window open", rotation{CurrentRoot: a, NextRoot: &b}, a, both, false, false},
		{"already on next", rotation{CurrentRoot: a, NextRoot: &b}, b, both, true, false},
		{"window ended", rotation{CurrentRoot: a, NextRoot: &b}, a, both, true, true},
		{"next became current", rotation{CurrentRoot: b}, a, both, false, true},
		{"emergency", rotation{CurrentRoot: c, Emergency: true}, a, both, false, true},
		{"not in bundle", rotation{CurrentRoot: a}, a, []*x509.Certificate{rb.cert}, false, true},
		{"no rotation file", rotation{}, a, both, false, false},
	}
	for _, tc := range cases {
		if got := tc.rot.replaceReason(tc.root, tc.bundle, tc.passed) != ""; got != tc.want {
			t.Errorf("%s: replace %v, want %v", tc.name, got, tc.want)
		}
	}
}

// keyHits lists files under dirs that hold the key in any encoding.
func keyHits(t *testing.T, key *ecdsa.PrivateKey, dirs ...string) []string {
	t.Helper()
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sec1, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	d, err := key.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	var hits []string
	for _, dir := range dirs {
		_ = filepath.WalkDir(dir, func(p string, de fs.DirEntry, err error) error {
			if err != nil || de.IsDir() {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			if bytes.Contains(b, []byte("PRIVATE KEY")) || bytes.Contains(b, pkcs8) || bytes.Contains(b, sec1) || bytes.Contains(b, d) {
				hits = append(hits, p)
			}
			return nil
		})
	}
	return hits
}

func TestKeyNeverWrittenToDisk(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	e := newEnv(t)
	var keys []*ecdsa.PrivateKey
	for range 3 {
		e.tick()
		keys = append(keys, e.c.key)
		e.clk.Advance(13 * time.Hour)
	}
	for i, k := range keys {
		if hits := keyHits(t, k, tmp, e.dir, os.TempDir()); len(hits) != 0 {
			t.Fatalf("key %d found on disk: %v", i, hits)
		}
	}
	if keys[0].Equal(keys[1]) || keys[1].Equal(keys[2]) {
		t.Fatal("a renewal reused the key")
	}
	// Control: the scan finds a key that is written.
	der, _ := x509.MarshalPKCS8PrivateKey(keys[2])
	e.write(filepath.Join(tmp, "leak"), der)
	if hits := keyHits(t, keys[2], tmp); len(hits) != 1 {
		t.Fatalf("control: scan found %v", hits)
	}
}

func TestNewChecksConfig(t *testing.T) {
	good := Config{URL: "https://operator.kubescape.svc:8446", TokenPath: "t", BundlePath: "b", Node: "n", Authority: ca.NewAuthority(0, nil)}
	c, err := New(good)
	if err != nil {
		t.Fatal(err)
	}
	if c.endpoint != "https://operator.kubescape.svc:8446"+Path || c.host != "operator.kubescape.svc" {
		t.Fatalf("endpoint %q host %q", c.endpoint, c.host)
	}
	for name, mut := range map[string]func(*Config){
		"plain http": func(c *Config) { c.URL = "http://operator.kubescape.svc:8446" },
		"path":       func(c *Config) { c.URL = "https://operator.kubescape.svc:8446/other" },
		"no node":    func(c *Config) { c.Node = "" },
		"no token":   func(c *Config) { c.TokenPath = "" },
		"no bundle":  func(c *Config) { c.BundlePath = "" },
		"no ca":      func(c *Config) { c.Authority = nil },
	} {
		cfg := good
		mut(&cfg)
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRunInstallsAndStops(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	replaced := e.auth.Replaced()
	go func() {
		e.c.Run(ctx)
		close(done)
	}()
	select {
	case <-replaced:
	case <-time.After(10 * time.Second):
		t.Fatal("no intermediate from Run")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
	if e.c.Status().RootFingerprint != fp(e.rootA) {
		t.Fatalf("status %+v", e.c.Status())
	}
}

func TestIssuerServedThroughAnIntermediateGetsNoToken(t *testing.T) {
	e := newEnv(t)
	inter := newIntermediateCA(t, e.rootA)
	leaf := servingLeaf(t, inter)
	leaf.Certificate = append(leaf.Certificate, inter.cert.Raw)
	iss := newFakeIssuerWith(t, leaf, e.rootA, e.clk.Now)
	c, err := New(Config{
		URL: iss.srv.URL, TokenPath: e.tokenPath, BundlePath: e.bundle, RotationPath: e.rotPath,
		Node: "node-a", Authority: e.auth, Now: e.clk.Now, Rand: func() float64 { return e.rand },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.renew(context.Background()); err == nil || !strings.Contains(err.Error(), "signed directly by a trusted root") {
		t.Fatalf("error %v, want a refusal of the intermediate-signed serving certificate", err)
	}
	if iss.requests() != 0 {
		t.Fatal("the token reached an issuer served through an intermediate")
	}
	// Control: the root-signed issuer of the same env is accepted.
	if err := e.c.renew(context.Background()); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestRepeated429sBackOff(t *testing.T) {
	e := newEnv(t)
	e.iss.set(func(f *fakeIssuer) { f.status, f.retryAfter = http.StatusTooManyRequests, "1" })
	var waits []time.Duration
	for range 4 {
		w := e.tick()
		waits = append(waits, w)
		e.clk.Advance(w)
	}
	if waits[0] != 2*time.Second || waits[3] != 16*time.Second {
		t.Fatalf("waits %v, want the backoff to grow past a 1s Retry-After", waits)
	}
}
