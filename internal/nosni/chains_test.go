package nosni

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeEnvoy stands in for the node controller and Envoy: each push takes the chains built
// now, and Envoy accepts a version after ackDelay unless it never answers.
type fakeEnvoy struct {
	c        *Chains
	ackDelay time.Duration
	silent   atomic.Bool // never accepts
	pushErr  atomic.Pointer[error]

	mu      sync.Mutex
	pushes  [][]netip.AddrPort
	seq     uint64
	acked   uint64
	changed int
	ackCh   chan struct{}
}

func newFakeEnvoy(cfg Config) *fakeEnvoy {
	e := &fakeEnvoy{ackCh: make(chan struct{})}
	e.c = New(cfg, Hooks{
		Push: func(context.Context) (uint64, error) {
			if err := e.pushErr.Load(); err != nil {
				return 0, *err
			}
			e.mu.Lock()
			e.pushes = append(e.pushes, e.c.Destinations())
			e.seq++
			seq := e.seq
			e.mu.Unlock()
			if !e.silent.Load() {
				time.AfterFunc(e.ackDelay, func() {
					e.mu.Lock()
					e.acked = max(e.acked, seq)
					close(e.ackCh)
					e.ackCh = make(chan struct{})
					e.mu.Unlock()
				})
			}
			return seq, nil
		},
		WaitAcked: func(ctx context.Context, seq uint64) error {
			for {
				e.mu.Lock()
				acked, ch := e.acked, e.ackCh
				e.mu.Unlock()
				if acked >= seq {
					return nil
				}
				select {
				case <-ch:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		},
		Admit: func(context.Context) error { return nil },
		Changed: func() {
			e.mu.Lock()
			e.changed++
			e.mu.Unlock()
		},
	})
	return e
}

func (e *fakeEnvoy) pushCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.pushes)
}

func (e *fakeEnvoy) run(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.c.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func add(t *testing.T, c *Chains, dst string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return c.Add(ctx, ap(dst))
}

func TestAddWaitsForEnvoyThenReusesTheChain(t *testing.T) {
	e := newFakeEnvoy(Config{AckTimeout: time.Second})
	e.ackDelay = 30 * time.Millisecond
	e.run(t)
	start := time.Now()
	name, err := add(t, e.c, "172.30.0.30:443")
	if err != nil || name != "ip-172-30-0-30-p443.nosni.invalid" {
		t.Fatalf("Add = %q, %v", name, err)
	}
	if time.Since(start) < e.ackDelay {
		t.Fatalf("Add returned after %v, before Envoy accepted the listener", time.Since(start))
	}
	if !e.c.Has(name) || len(e.c.Destinations()) != 1 {
		t.Fatalf("Has = %v, Destinations = %v", e.c.Has(name), e.c.Destinations())
	}
	// The same destination again: no push, answered at once.
	before := e.pushCount()
	start = time.Now()
	if _, err := add(t, e.c, "172.30.0.30:443"); err != nil {
		t.Fatal(err)
	}
	if e.pushCount() != before || time.Since(start) > 20*time.Millisecond {
		t.Fatalf("a known chain pushed again (%d -> %d) or waited %v", before, e.pushCount(), time.Since(start))
	}
	if c := e.c.Counts(); c.Added != 1 || c.Reused != 1 || c.Chains != 1 {
		t.Fatalf("counts %+v", c)
	}
}

func TestAMappedDestinationIsItsIPv4ChainAndIPv6GetsItsOwn(t *testing.T) {
	e := newFakeEnvoy(Config{AckTimeout: time.Second})
	e.run(t)
	if name, err := add(t, e.c, "[::ffff:172.30.0.30]:443"); err != nil || name != "ip-172-30-0-30-p443.nosni.invalid" {
		t.Fatalf("mapped: Add = %q, %v", name, err)
	}
	if name, err := add(t, e.c, "172.30.0.30:443"); err != nil || name != "ip-172-30-0-30-p443.nosni.invalid" {
		t.Fatalf("Add = %q, %v", name, err)
	}
	v6, err := add(t, e.c, "[2001:DB8:0::7]:443")
	if err != nil || v6 != "ip6-2001-db8--7-p443.nosni.invalid" {
		t.Fatalf("IPv6: Add = %q, %v", v6, err)
	}
	got := e.c.Destinations()
	want := []netip.AddrPort{ap("172.30.0.30:443"), ap("[2001:db8::7]:443")}
	if !slices.Equal(got, want) {
		t.Fatalf("Destinations = %v, want %v", got, want)
	}
	if c := e.c.Counts(); c.Added != 2 || c.Reused != 1 {
		t.Fatalf("counts %+v", c)
	}
}

func TestConcurrentAddsShareOnePush(t *testing.T) {
	e := newFakeEnvoy(Config{AckTimeout: time.Second, Coalesce: 20 * time.Millisecond})
	e.ackDelay = 10 * time.Millisecond
	e.run(t)
	var wg sync.WaitGroup
	errs := make(chan error, 40)
	for i := range 20 {
		for range 2 { // two connections to each destination
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := add(t, e.c, netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 1, byte(i + 1)}), 443).String())
				errs <- err
			}()
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	// Negative control for the coalescing: without it, 20 new chains would be 20 pushes.
	if n := e.pushCount(); n > 3 {
		t.Fatalf("%d pushes for 20 new chains", n)
	}
	if got := len(e.c.Destinations()); got != 20 {
		t.Fatalf("%d destinations", got)
	}
}

func TestAPushWaitingForEnvoyBatchesTheNextOnes(t *testing.T) {
	e := newFakeEnvoy(Config{AckTimeout: time.Second, Coalesce: time.Millisecond})
	e.ackDelay = 100 * time.Millisecond
	e.run(t)
	first := make(chan error, 1)
	go func() { _, err := add(t, e.c, "10.0.2.1:443"); first <- err }()
	time.Sleep(30 * time.Millisecond) // the first push is waiting for its ACK
	var wg sync.WaitGroup
	for i := range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := add(t, e.c, netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 3, byte(i + 1)}), 443).String()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if n := e.pushCount(); n != 2 {
		t.Fatalf("%d pushes, want 2: one, then the five that came while it waited", n)
	}
}

func TestTheCapRefusesNewChainsOnly(t *testing.T) {
	e := newFakeEnvoy(Config{Cap: 2, AckTimeout: time.Second})
	e.run(t)
	for _, d := range []string{"10.0.0.1:443", "10.0.0.2:443"} {
		if _, err := add(t, e.c, d); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := add(t, e.c, "10.0.0.3:443"); !errors.Is(err, ErrOverCap) {
		t.Fatalf("third chain: %v, want ErrOverCap", err)
	}
	if _, err := add(t, e.c, "10.0.0.1:443"); err != nil {
		t.Fatalf("a chain under the cap: %v", err)
	}
	if c := e.c.Counts(); c.RefusedOverCap != 1 || c.Chains != 2 {
		t.Fatalf("counts %+v", c)
	}
}

func TestARateLimitedChainIsDroppedAndNotPushed(t *testing.T) {
	e := newFakeEnvoy(Config{AckTimeout: time.Second})
	limited := errors.New("limited")
	e.c.hooks.Admit = func(context.Context) error { return limited }
	e.run(t)
	if _, err := add(t, e.c, "10.0.0.1:443"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("Add = %v, want ErrRateLimited", err)
	}
	if e.pushCount() != 0 || e.c.Has(Name(ap("10.0.0.1:443"))) || len(e.c.Destinations()) != 0 || e.c.Counts().Chains != 0 {
		t.Fatalf("a refused chain stayed: pushes %d, counts %+v", e.pushCount(), e.c.Counts())
	}
}

func TestAChainEnvoyDoesNotAcceptInTimeFails(t *testing.T) {
	e := newFakeEnvoy(Config{AckTimeout: 50 * time.Millisecond})
	e.silent.Store(true)
	e.run(t)
	start := time.Now()
	if _, err := add(t, e.c, "10.0.0.1:443"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Add = %v, want the ACK wait's deadline", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Add waited %v", d)
	}
	if e.c.Has(Name(ap("10.0.0.1:443"))) || e.c.Counts().Failed != 1 {
		t.Fatalf("the failed chain stayed: %+v", e.c.Counts())
	}
	e.mu.Lock()
	changed := e.changed
	e.mu.Unlock()
	if changed != 1 {
		t.Fatalf("Changed called %d times, want 1 so the next listener drops the chain", changed)
	}
	// Envoy answers again: the next ask adds it.
	e.silent.Store(false)
	if _, err := add(t, e.c, "10.0.0.1:443"); err != nil {
		t.Fatal(err)
	}
}

func TestAPushErrorFailsTheChain(t *testing.T) {
	e := newFakeEnvoy(Config{AckTimeout: time.Second})
	boom := errors.New("view not synced")
	e.pushErr.Store(&boom)
	e.run(t)
	if _, err := add(t, e.c, "10.0.0.1:443"); !errors.Is(err, boom) {
		t.Fatalf("Add = %v, want the push error", err)
	}
	if len(e.c.Destinations()) != 0 {
		t.Fatal("the failed chain stayed")
	}
}

func TestIdleChainsAreReleased(t *testing.T) {
	now := time.Unix(1000, 0)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	e := newFakeEnvoy(Config{IdleAfter: time.Minute, AckTimeout: time.Second, Now: clock})
	e.run(t)
	for _, d := range []string{"10.0.0.1:443", "10.0.0.2:443"} {
		if _, err := add(t, e.c, d); err != nil {
			t.Fatal(err)
		}
	}
	advance(40 * time.Second)
	if _, err := add(t, e.c, "10.0.0.2:443"); err != nil { // asked for again: stays
		t.Fatal(err)
	}
	advance(30 * time.Second)
	if n := e.c.Sweep(); n != 1 {
		t.Fatalf("Sweep released %d, want 1", n)
	}
	if got := e.c.Destinations(); len(got) != 1 || got[0] != ap("10.0.0.2:443") {
		t.Fatalf("Destinations = %v", got)
	}
	if e.c.Has(Name(ap("10.0.0.1:443"))) {
		t.Fatal("a released chain's leaf may still be minted")
	}
	e.mu.Lock()
	changed := e.changed
	e.mu.Unlock()
	if changed != 1 {
		t.Fatalf("Changed called %d times after a release", changed)
	}
	// Negative control: with release off, nothing goes.
	off := New(Config{IdleAfter: -1}, Hooks{})
	if off.Sweep() != 0 {
		t.Fatal("released with IdleAfter < 0")
	}
}

func TestAChainBeingAddedIsNotInTheListenerUntilAdmitted(t *testing.T) {
	e := newFakeEnvoy(Config{AckTimeout: time.Second})
	release := make(chan struct{})
	e.c.hooks.Admit = func(context.Context) error { <-release; return nil }
	e.run(t)
	done := make(chan error, 1)
	go func() { _, err := add(t, e.c, "10.0.0.1:443"); done <- err }()
	time.Sleep(20 * time.Millisecond)
	if e.c.Has(Name(ap("10.0.0.1:443"))) || len(e.c.Destinations()) != 0 {
		t.Fatal("a chain waiting for its token is already in the listener")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !e.c.Has(Name(ap("10.0.0.1:443"))) {
		t.Fatal("the admitted chain is missing")
	}
}

func TestStoppingFailsTheWaitingChains(t *testing.T) {
	e := newFakeEnvoy(Config{AckTimeout: time.Second})
	e.silent.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.c.Run(ctx); close(done) }()
	cancel()
	<-done
	start := time.Now()
	if _, err := add(t, e.c, "10.0.0.1:443"); !errors.Is(err, ErrStopped) || time.Since(start) > time.Second {
		t.Fatalf("Add with Run stopped: %v after %v", err, time.Since(start))
	}
}

func TestHandler(t *testing.T) {
	e := newFakeEnvoy(Config{Cap: 1, AckTimeout: 100 * time.Millisecond})
	e.run(t)
	post := func(body string) (int, string) {
		rec := httptest.NewRecorder()
		e.c.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, Path, strings.NewReader(body)))
		return rec.Code, rec.Body.String()
	}
	code, body := post(`{"destination":"172.30.0.30:443"}`)
	var resp response
	if code != http.StatusOK || json.Unmarshal([]byte(body), &resp) != nil || resp.ServerName != "ip-172-30-0-30-p443.nosni.invalid" {
		t.Fatalf("new chain: %d %s", code, body)
	}
	if code, body := post(`{"destination":"10.0.0.9:443"}`); code != http.StatusTooManyRequests {
		t.Fatalf("over the cap: %d %s", code, body)
	}
	for _, bad := range []string{`{"destination":"0.0.0.0:443"}`, `{"destination":"x"}`, `{"x":1}`, strings.Repeat(" ", 600) + `{"destination":"10.0.0.1:443"}`} {
		if code, body := post(bad); code != http.StatusBadRequest {
			t.Fatalf("%.40q: %d %s", bad, code, body)
		}
	}
	e.c.cfg.Cap = 10
	e.silent.Store(true)
	if code, body := post(`{"destination":"10.0.0.8:443"}`); code != http.StatusServiceUnavailable {
		t.Fatalf("not accepted in time: %d %s", code, body)
	}
	limited := New(Config{}, Hooks{Admit: func(context.Context) error { return errors.New("no token") }})
	quota := New(Config{Cap: 4, PerSource: 1}, Hooks{})
	quota.owned[netip.MustParseAddr("172.30.0.21")] = 1
	rec0 := httptest.NewRecorder()
	quota.ServeHTTP(rec0, httptest.NewRequest(http.MethodPost, Path, strings.NewReader(`{"destination":"10.0.0.1:443","source":"172.30.0.21"}`)))
	if rec0.Code != http.StatusTooManyRequests {
		t.Fatalf("over the quota: %d", rec0.Code)
	}
	rec := httptest.NewRecorder()
	limited.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, Path, strings.NewReader(`{"destination":"10.0.0.1:443"}`)))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("rate limited: %d", rec.Code)
	}
}

func TestTheAccessLogKeepsABusyChain(t *testing.T) {
	now := time.Unix(1000, 0)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	e := newFakeEnvoy(Config{IdleAfter: time.Minute, AckTimeout: time.Second, Now: clock})
	e.run(t)
	name, err := add(t, e.c, "10.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := add(t, e.c, "10.0.0.2:443"); err != nil {
		t.Fatal(err)
	}
	advance(50 * time.Second)
	e.c.Touch(name)
	e.c.Touch("api.example.com") // not a chain: ignored
	advance(20 * time.Second)
	if n := e.c.Sweep(); n != 1 {
		t.Fatalf("Sweep released %d, want only the untouched chain", n)
	}
	if !e.c.Has(name) {
		t.Fatal("the touched chain was released")
	}
}

func addFrom(t *testing.T, c *Chains, dst, src string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return c.AddFrom(ctx, ap(dst), netip.MustParseAddr(src))
}

func TestOnePodCannotFillTheCap(t *testing.T) {
	e := newFakeEnvoy(Config{Cap: 8, AckTimeout: time.Second}) // PerSource defaults to 2
	e.run(t)
	for _, d := range []string{"10.0.0.1:443", "10.0.0.2:443"} {
		if _, err := addFrom(t, e.c, d, "172.30.0.21"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := addFrom(t, e.c, "10.0.0.3:443", "172.30.0.21"); !errors.Is(err, ErrOverQuota) {
		t.Fatalf("third chain from one pod: %v, want ErrOverQuota", err)
	}
	// Another pod adds its own, and reuses the first pod's chain without spending its quota.
	for _, d := range []string{"10.0.0.1:443", "10.0.0.3:443", "10.0.0.4:443"} {
		if _, err := addFrom(t, e.c, d, "172.30.0.22"); err != nil {
			t.Fatalf("other pod, %s: %v", d, err)
		}
	}
	if c := e.c.Counts(); c.RefusedQuota != 1 || c.PerSource != 2 || c.Chains != 4 {
		t.Fatalf("counts %+v", c)
	}
	// A released chain gives its slot back.
	e.c.mu.Lock()
	for name, en := range e.c.entries {
		if en.dst == ap("10.0.0.2:443") {
			e.c.dropLocked(name, en)
		}
	}
	e.c.mu.Unlock()
	if _, err := addFrom(t, e.c, "10.0.0.5:443", "172.30.0.21"); err != nil {
		t.Fatalf("after a release: %v", err)
	}
	// Negative control: with no source the quota does not apply.
	if _, err := add(t, e.c, "10.0.0.6:443"); err != nil {
		t.Fatal(err)
	}
}

func TestACallerThatGoesAwayIsNotRateLimited(t *testing.T) {
	e := newFakeEnvoy(Config{AckTimeout: time.Second})
	e.c.hooks.Admit = func(ctx context.Context) error { <-ctx.Done(); return ErrRateLimited }
	e.run(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := e.c.Add(ctx, ap("10.0.0.1:443")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Add = %v, want the caller's deadline", err)
	}
	if c := e.c.Counts(); c.RefusedRate != 0 || c.Chains != 0 {
		t.Fatalf("counts %+v", c)
	}
}

func TestTheAnswerComesBeforeTheFilterGivesUp(t *testing.T) {
	for _, tc := range []struct {
		callout, filter, want time.Duration
	}{
		{750 * time.Millisecond, 0, 675 * time.Millisecond},
		{750 * time.Millisecond, 300 * time.Millisecond, 270 * time.Millisecond},
		{750 * time.Millisecond, time.Second, 675 * time.Millisecond},
		{30 * time.Millisecond, 0, 27 * time.Millisecond},
	} {
		c := New(Config{CalloutTimeout: tc.callout}, Hooks{})
		if got := c.deadline(tc.filter); got != tc.want {
			t.Errorf("callout %v, filter %v: deadline %v, want %v", tc.callout, tc.filter, got, tc.want)
		}
		if c.cfg.AckTimeout+c.cfg.Coalesce >= c.deadline(0) {
			t.Errorf("callout %v: ack %v + coalesce %v not under the deadline %v", tc.callout, c.cfg.AckTimeout, c.cfg.Coalesce, c.deadline(0))
		}
	}
}

func TestCheckIdle(t *testing.T) {
	for _, tc := range []struct {
		idle, cache, flush time.Duration
		err, warn          bool
	}{
		{10 * time.Minute, 10 * time.Second, time.Minute, false, false},
		{10 * time.Second, 10 * time.Second, time.Second, true, false},
		{5 * time.Second, 10 * time.Second, time.Second, true, false},
		{time.Minute, 10 * time.Second, 30 * time.Second, false, true},
		{-1, 10 * time.Second, time.Hour, false, false},
	} {
		warn, err := CheckIdle(tc.idle, tc.cache, tc.flush)
		if (err != nil) != tc.err || (warn != "") != tc.warn {
			t.Errorf("%+v: warning %q, error %v", tc, warn, err)
		}
	}
}
