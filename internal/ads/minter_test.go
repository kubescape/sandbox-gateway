package ads

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kubescape/sandbox-gateway/internal/ca"
)

// clock is a fake time source. Sleep records the wait and, when advance is
// set, moves the clock by it.
type clock struct {
	mu      sync.Mutex
	t       time.Time
	advance bool
	slept   []time.Duration
}

func newClock() *clock { return &clock{t: time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)} }

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func (c *clock) sleep(_ context.Context, d time.Duration) error {
	c.mu.Lock()
	c.slept = append(c.slept, d)
	if c.advance {
		c.t = c.t.Add(d)
	}
	c.mu.Unlock()
	return nil
}

func (c *clock) waits() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.slept...)
}

// authority returns an authority with a stand-in intermediate, on clk.
func authority(t *testing.T, clk *clock, leafTTL time.Duration) (*ca.Authority, *ca.SelfSigned) {
	t.Helper()
	a := ca.NewAuthority(leafTTL, clk.now)
	issuer, err := ca.NewSelfSigned(a, nil, nil, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := issuer.Issue(); err != nil {
		t.Fatal(err)
	}
	return a, issuer
}

func newTestMinter(t *testing.T, clk *clock, cfg MinterConfig) (*Minter, *ca.Authority) {
	t.Helper()
	a, _ := authority(t, clk, time.Hour)
	cfg.Now, cfg.Sleep = clk.now, clk.sleep
	if cfg.Rate == 0 {
		cfg.Rate = -1
	}
	if cfg.IdleJitter == 0 {
		cfg.IdleJitter = -1 // exact deadlines, unless a test asks
	}
	return NewMinter(a, cfg), a
}

func leafCert(t *testing.T, l ca.Leaf) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode(l.CertPEM)
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestMintsAnyHostnameOnceAndCachesIt(t *testing.T) {
	m, _ := newTestMinter(t, newClock(), MinterConfig{})
	ctx := context.Background()
	first, err := m.Get(ctx, "api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got := leafCert(t, first).DNSNames; !slices.Equal(got, []string{"api.example.com"}) {
		t.Fatalf("SANs = %v", got)
	}
	again, err := m.Get(ctx, "api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if again.Serial != first.Serial {
		t.Fatal("a cached name was minted again")
	}
	if c := m.Counts(); c.Minted != 1 || c.Cached != 1 {
		t.Fatalf("counts = %+v", c)
	}
}

func TestAnIPLiteralSNIIsRefused(t *testing.T) {
	m, a := newTestMinter(t, newClock(), MinterConfig{})
	for _, ip := range []string{"203.0.113.7", "2001:db8::1"} {
		if _, err := m.Get(context.Background(), ip); !errors.Is(err, ErrRefusedName) {
			t.Fatalf("%s: err = %v, want a refusal", ip, err)
		}
	}
	if len(a.Held()) != 0 || m.Counts().Cached != 0 {
		t.Fatal("a refused IP literal left a leaf behind")
	}
	// Negative control: the authority itself still mints an IP SAN, for the
	// SNI-less path; only the SNI path refuses.
	l, err := a.Leaf("203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	if c := leafCert(t, l); len(c.IPAddresses) != 1 || c.IPAddresses[0].String() != "203.0.113.7" || len(c.DNSNames) != 0 {
		t.Fatalf("IP SANs %v, DNS SANs %v", c.IPAddresses, c.DNSNames)
	}
}

func TestNamesThatAreNeverMinted(t *testing.T) {
	m, _ := newTestMinter(t, newClock(), MinterConfig{})
	for _, name := range []string{DefaultName, "ip-10-0-0-1.nosni.invalid", "invalid", "", "has space.com", "a..b", "-x.com", "x/y.com"} {
		if _, err := m.Get(context.Background(), name); !errors.Is(err, ErrRefusedName) {
			t.Errorf("%q: err = %v, want a refusal", name, err)
		}
	}
	// Negative control: a plain name is minted by the same minter.
	if _, err := m.Get(context.Background(), "ok.example.com"); err != nil {
		t.Fatal(err)
	}
	if c := m.Counts(); c.RefusedName != 8 || c.RefusedInCluster != 0 || c.Cached != 1 {
		t.Fatalf("counts = %+v", c)
	}
}

func TestInClusterNamesAreNeverMinted(t *testing.T) {
	m, _ := newTestMinter(t, newClock(), MinterConfig{})
	refused := []string{"svc", "kubernetes.default.svc", "operator.kubescape.svc", "cluster.local", "operator.kubescape.svc.cluster.local", "X.Default.SVC"}
	for _, name := range refused {
		if Mintable(name) {
			t.Errorf("%q is mintable", name)
		}
		if _, err := m.Get(context.Background(), name); !errors.Is(err, ErrInClusterName) {
			t.Errorf("%q: err = %v, want an in-cluster refusal", name, err)
		}
	}
	// Negative control: names that only look alike are minted.
	for _, name := range []string{"svc.example.com", "mysvc", "api.notsvc", "cluster.local.example.com", "xcluster.local"} {
		if _, err := m.Get(context.Background(), name); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
	if c := m.Counts(); c.RefusedInCluster != int64(len(refused)) || c.RefusedName != 0 || c.Cached != 5 || c.Minted != 5 {
		t.Fatalf("counts = %+v", c)
	}
}

func TestMalformedInClusterNamesGetTheGenericRefusal(t *testing.T) {
	m, _ := newTestMinter(t, newClock(), MinterConfig{})
	malformed := []string{".svc", "has space.svc", "a..b.cluster.local", "-x.ns.svc", "x/y.cluster.local", strings.Repeat("a.", 125) + "x.svc"}
	for _, name := range malformed {
		if _, err := m.Get(context.Background(), name); !errors.Is(err, ErrRefusedName) {
			t.Errorf("%q: err = %v, want the generic refusal", name, err)
		}
	}
	// Negative control: well-formed in-cluster names still get the in-cluster refusal.
	if _, err := m.Get(context.Background(), "ok.ns.svc"); !errors.Is(err, ErrInClusterName) {
		t.Fatalf("ok.ns.svc: err = %v", err)
	}
	if c := m.Counts(); c.RefusedName != int64(len(malformed)) || c.RefusedInCluster != 1 {
		t.Fatalf("counts = %+v", c)
	}
}

func TestTheCapRefusesNewNamesAndKeepsCachedOnes(t *testing.T) {
	clk := newClock()
	m, _ := newTestMinter(t, clk, MinterConfig{Cap: 2, IdleAfter: 10 * time.Minute})
	ctx := context.Background()
	for _, n := range []string{"a.example.com", "b.example.com"} {
		if _, err := m.Get(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Get(ctx, "c.example.com"); !errors.Is(err, ErrOverCap) {
		t.Fatalf("third name: err = %v, want over cap", err)
	}
	if _, err := m.Get(ctx, "a.example.com"); err != nil {
		t.Fatalf("a cached name must keep working over the cap: %v", err)
	}
	if c := m.Counts(); c.RefusedOverCap != 1 || c.Cached != 2 || c.Cap != 2 {
		t.Fatalf("counts = %+v", c)
	}
	// Negative control: once b goes idle the slot is free and c is minted.
	clk.add(6 * time.Minute)
	m.Touch("a.example.com")
	clk.add(5 * time.Minute)
	if gone := m.Sweep(); !slices.Equal(gone, []string{"b.example.com"}) {
		t.Fatalf("swept %v", gone)
	}
	if _, err := m.Get(ctx, "c.example.com"); err != nil {
		t.Fatalf("after a release: %v", err)
	}
}

func TestTheRateLimitDelaysThenRefuses(t *testing.T) {
	clk := newClock() // the clock stands still, so each wait grows
	m, _ := newTestMinter(t, clk, MinterConfig{Rate: 10, Burst: 1, MaxDelay: 150 * time.Millisecond})
	ctx := context.Background()
	if _, err := m.Get(ctx, "a.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Get(ctx, "b.example.com"); err != nil {
		t.Fatalf("within the bound: %v", err)
	}
	if got := clk.waits(); !slices.Equal(got, []time.Duration{100 * time.Millisecond}) {
		t.Fatalf("waits = %v, want one of 100ms", got)
	}
	if _, err := m.Get(ctx, "c.example.com"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("past the bound: err = %v, want a refusal", err)
	}
	if len(clk.waits()) != 1 {
		t.Fatal("a refusal must not wait first")
	}
	if c := m.Counts(); c.RateLimited != 2 || c.RefusedRate != 1 || c.Minted != 2 {
		t.Fatalf("counts = %+v", c)
	}
	// A cached name never touches the limiter.
	if _, err := m.Get(ctx, "a.example.com"); err != nil {
		t.Fatal(err)
	}
	// A refusal is not sticky: a second later there is a token again.
	clk.add(time.Second)
	if _, err := m.Get(ctx, "c.example.com"); err != nil {
		t.Fatalf("after a second: %v", err)
	}
}

func TestWithoutARateLimitNothingWaits(t *testing.T) {
	// Negative control for the rate limit test: the same three names, no limit.
	clk := newClock()
	m, _ := newTestMinter(t, clk, MinterConfig{Rate: -1})
	for _, n := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		if _, err := m.Get(context.Background(), n); err != nil {
			t.Fatal(err)
		}
	}
	if len(clk.waits()) != 0 || m.Counts().RateLimited != 0 {
		t.Fatalf("waits %v, counts %+v", clk.waits(), m.Counts())
	}
}

func TestADelayedNameGivesItsTokenBackWhenTheAskEnds(t *testing.T) {
	clk := newClock()
	m, _ := newTestMinter(t, clk, MinterConfig{Rate: 10, Burst: 1, MaxDelay: 150 * time.Millisecond})
	m.cfg.Sleep = func(ctx context.Context, d time.Duration) error { return context.Canceled }
	if _, err := m.Get(context.Background(), "a.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Get(context.Background(), "b.example.com"); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if c := m.Counts(); c.Cached != 1 {
		t.Fatalf("a cancelled name was cached: %+v", c)
	}
	// The token came back, so the next wait is 100ms, not 200ms (refused).
	m.cfg.Sleep = clk.sleep
	if _, err := m.Get(context.Background(), "c.example.com"); err != nil {
		t.Fatalf("the cancelled ask kept its token: %v", err)
	}
}

func TestAdoptSkipsTheRateLimitButNotTheCap(t *testing.T) {
	clk := newClock()
	m, _ := newTestMinter(t, clk, MinterConfig{Cap: 2, Rate: 1, Burst: 1, MaxDelay: time.Millisecond})
	if _, err := m.Get(context.Background(), "a.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Get(context.Background(), "b.example.com"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("err = %v", err)
	}
	if _, err := m.Adopt(context.Background(), "b.example.com"); err != nil {
		t.Fatalf("a held name is adopted without a token: %v", err)
	}
	if _, err := m.Adopt(context.Background(), "c.example.com"); !errors.Is(err, ErrOverCap) {
		t.Fatalf("adopting past the cap: err = %v", err)
	}
}

func TestOneNameAskedManyTimesAtOnceIsMintedOnce(t *testing.T) {
	m, _ := newTestMinter(t, newClock(), MinterConfig{})
	var wg sync.WaitGroup
	serials := make([]string, 32)
	for i := range serials {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l, err := m.Get(context.Background(), "same.example.com")
			if err != nil {
				t.Error(err)
			}
			serials[i] = l.Serial
		}()
	}
	wg.Wait()
	for _, s := range serials {
		if s != serials[0] {
			t.Fatal("two leaves for one name")
		}
	}
	if c := m.Counts(); c.Minted != 1 {
		t.Fatalf("minted %d", c.Minted)
	}
}

func TestIdleReleaseForgetsTheLeaf(t *testing.T) {
	clk := newClock()
	m, a := newTestMinter(t, clk, MinterConfig{IdleAfter: 10 * time.Minute})
	ctx := context.Background()
	if _, err := m.Get(ctx, "a.example.com"); err != nil {
		t.Fatal(err)
	}
	clk.add(5 * time.Minute)
	if _, err := m.Get(ctx, "b.example.com"); err != nil {
		t.Fatal(err)
	}
	clk.add(5 * time.Minute)
	if gone := m.Sweep(); !slices.Equal(gone, []string{"a.example.com"}) {
		t.Fatalf("swept %v", gone)
	}
	if slices.Contains(a.Held(), "a.example.com") {
		t.Fatal("the released name's leaf is still held")
	}
	if !slices.Equal(m.Names(), []string{"b.example.com"}) || m.Counts().Released != 1 {
		t.Fatalf("names %v, counts %+v", m.Names(), m.Counts())
	}
}

func TestTwoSpellingsShareALeafUntilBothAreReleased(t *testing.T) {
	clk := newClock()
	m, a := newTestMinter(t, clk, MinterConfig{IdleAfter: 10 * time.Minute})
	ctx := context.Background()
	if _, err := m.Get(ctx, "API.Example.com"); err != nil {
		t.Fatal(err)
	}
	clk.add(5 * time.Minute)
	if _, err := m.Get(ctx, "api.example.com"); err != nil {
		t.Fatal(err)
	}
	clk.add(5 * time.Minute)
	m.Sweep() // the upper-case spelling goes
	if !slices.Contains(a.Held(), "api.example.com") {
		t.Fatal("the leaf went while another spelling still uses it")
	}
	clk.add(5 * time.Minute)
	m.Sweep()
	if len(a.Held()) != 0 {
		t.Fatalf("held = %v", a.Held())
	}
}

func TestNamesAdoptedTogetherAreNotAllReleasedInOneSweep(t *testing.T) {
	sweepAt := func(jitter float64) (first, total int) {
		clk := newClock()
		m, _ := newTestMinter(t, clk, MinterConfig{Cap: 2000, IdleAfter: 20 * time.Minute, IdleJitter: jitter})
		for i := 0; i < 1000; i++ {
			if _, err := m.Adopt(context.Background(), fmt.Sprintf("n%04d.example.com", i)); err != nil {
				t.Fatal(err)
			}
		}
		clk.add(20 * time.Minute)
		first = len(m.Sweep())
		clk.add(5 * time.Minute)
		return first, first + len(m.Sweep())
	}
	first, total := sweepAt(0.25)
	if first == 0 || first > 700 || total != 1000 {
		t.Fatalf("with jitter: %d released at the nominal deadline, %d by +25%%", first, total)
	}
	// Negative control: without jitter all 1000 go in one sweep.
	if first, _ := sweepAt(-1); first != 1000 {
		t.Fatalf("without jitter: %d released at once", first)
	}
}

func TestTheIdleDeadlineIsStablePerName(t *testing.T) {
	m, _ := newTestMinter(t, newClock(), MinterConfig{IdleAfter: 20 * time.Minute, IdleJitter: 0.25})
	d := m.idleDeadline("api.example.com")
	if d != m.idleDeadline("api.example.com") || d < 15*time.Minute || d > 25*time.Minute {
		t.Fatalf("deadline %v", d)
	}
}

func TestANameReleasedAsIdleComesBackWithoutAToken(t *testing.T) {
	clk := newClock()
	m, _ := newTestMinter(t, clk, MinterConfig{Rate: 1, Burst: 1, MaxDelay: time.Millisecond, IdleAfter: 10 * time.Minute})
	ctx := context.Background()
	if _, err := m.Get(ctx, "a.example.com"); err != nil {
		t.Fatal(err)
	}
	clk.add(10 * time.Minute)
	if gone := m.Sweep(); !slices.Equal(gone, []string{"a.example.com"}) {
		t.Fatalf("swept %v", gone)
	}
	// Spend the one token, so the bucket is empty.
	if _, err := m.Get(ctx, "b.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Get(ctx, "a.example.com"); err != nil {
		t.Fatalf("a released name was rate limited: %v", err)
	}
	if c := m.Counts(); c.Readmitted != 1 {
		t.Fatalf("counts = %+v", c)
	}
	// Negative control: a name never admitted takes a token, and there is none.
	if _, err := m.Get(ctx, "c.example.com"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("a new name: err = %v", err)
	}
}

func TestAReleaseOlderThanTheWindowTakesATokenAgain(t *testing.T) {
	clk := newClock()
	m, _ := newTestMinter(t, clk, MinterConfig{Rate: 1, Burst: 1, MaxDelay: time.Millisecond, IdleAfter: time.Minute, ReadmitWithin: time.Hour})
	ctx := context.Background()
	if _, err := m.Get(ctx, "a.example.com"); err != nil {
		t.Fatal(err)
	}
	clk.add(time.Minute)
	m.Sweep()
	clk.add(2 * time.Hour)
	if _, err := m.Get(ctx, "b.example.com"); err != nil { // the refilled token
		t.Fatal(err)
	}
	if _, err := m.Get(ctx, "a.example.com"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("released two hours ago: err = %v", err)
	}
}

func TestTheReleasedSetIsBoundedByTheCap(t *testing.T) {
	clk := newClock()
	m, _ := newTestMinter(t, clk, MinterConfig{Cap: 3, IdleAfter: time.Minute})
	for i := 0; i < 3; i++ {
		for j := 0; j < 3; j++ {
			if _, err := m.Adopt(context.Background(), fmt.Sprintf("r%d-%d.example.com", i, j)); err != nil {
				t.Fatal(err)
			}
		}
		clk.add(time.Minute)
		m.Sweep()
	}
	if len(m.released) != 3 || len(m.releaseOrder) != 3 {
		t.Fatalf("released set holds %d (%d ordered), cap 3", len(m.released), len(m.releaseOrder))
	}
}

// The access log reports the SNI lowercased by the listener filter, while Envoy asked for it as sent.
func TestTouchInAnyCaseKeepsEverySpelling(t *testing.T) {
	clk := newClock()
	m, _ := newTestMinter(t, clk, MinterConfig{IdleAfter: 10 * time.Minute, IdleJitter: -1})
	ctx := context.Background()
	for _, n := range []string{"API.Example.com", "api.example.COM", "idle.example.com"} {
		if _, err := m.Get(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	clk.add(9 * time.Minute)
	m.Touch("api.example.com")
	m.Touch("never.example.com") // not cached: nothing to do
	clk.add(2 * time.Minute)
	if gone := m.Sweep(); !slices.Equal(gone, []string{"idle.example.com"}) {
		t.Fatalf("swept %v, want only the idle name", gone)
	}
	if names := m.Names(); !slices.Equal(names, []string{"API.Example.com", "api.example.COM"}) {
		t.Fatalf("names %v", names)
	}
}
