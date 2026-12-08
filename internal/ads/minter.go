package ads

import (
	"context"
	"errors"
	"hash/fnv"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kubescape/sandbox-gateway/internal/ca"
	"github.com/kubescape/sandbox-gateway/internal/nosni"
)

// DefaultName is the name Envoy asks for when a ClientHello has no SNI. It is
// never minted, so such a handshake fails at once.
const DefaultName = "no-sni.refused.invalid"

// Refusals. Each one goes back to Envoy as removed_resources.
var (
	ErrRefusedName = errors.New("ads: name is never minted")
	// ErrInClusterName refuses svc and cluster.local names, which the operator's intermediate cannot sign.
	ErrInClusterName = errors.New("ads: svc and cluster.local names cannot be signed by the node intermediate")
	ErrOverCap       = errors.New("ads: the node's name cap is reached")
	ErrRateLimited   = errors.New("ads: the mint rate limit is reached")
)

// Leaves mints and holds leaf certificates. *ca.Authority satisfies it.
type Leaves interface {
	// Leaf returns the leaf for name, minting or renewing it as needed.
	Leaf(name string) (ca.Leaf, error)
	// Forget drops the leaf held for name.
	Forget(name string)
}

// MinterConfig bounds minting. Zero values take the defaults below.
type MinterConfig struct {
	// Cap is the most names cached at once. Default 5000.
	Cap int
	// Rate is new names minted per second across the node; < 0 turns the
	// limit off. Default 100.
	Rate float64
	// Burst is how many new names may be minted at once. Default 50.
	Burst int
	// MaxDelay is the longest a new name waits for the rate limit before it
	// is refused. Default 1.5s.
	MaxDelay time.Duration
	// IdleAfter releases a name not asked for or touched for this long.
	// Default 20m; < 0 never releases.
	IdleAfter time.Duration
	// IdleJitter spreads each name's idle deadline by up to this fraction
	// either way, the same for a name every time, so names admitted together
	// do not all go in one sweep. Default 0.25; < 0 turns it off.
	IdleJitter float64
	// ReadmitWithin lets a name released as idle this long ago come back
	// without a rate-limit token. Default 24h.
	ReadmitWithin time.Duration
	// NoSNIChain reports whether a made-up no-SNI name has a chain; only then is it minted, outside the rate limit and Cap. Nil refuses all.
	NoSNIChain func(name string) bool
	Now        func() time.Time
	// Sleep waits d or until ctx ends. Tests replace it.
	Sleep func(ctx context.Context, d time.Duration) error
}

func (c MinterConfig) withDefaults() MinterConfig {
	if c.Cap <= 0 {
		c.Cap = 5000
	}
	if c.Rate == 0 {
		c.Rate = 100
	}
	if c.Burst <= 0 {
		c.Burst = 50
	}
	if c.MaxDelay <= 0 {
		c.MaxDelay = 1500 * time.Millisecond
	}
	if c.IdleAfter == 0 {
		c.IdleAfter = 20 * time.Minute
	}
	if c.IdleJitter == 0 {
		c.IdleJitter = 0.25
	}
	if c.ReadmitWithin <= 0 {
		c.ReadmitWithin = 24 * time.Hour
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Sleep == nil {
		c.Sleep = sleep
	}
	return c
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Counts are the minter's counters, for the node status and the debug page.
type Counts struct {
	Cached, Cap int
	// Minted counts new names minted since start; renewals are not counted.
	Minted int64
	// RateLimited counts new names the rate limit delayed or refused;
	// RefusedRate only the refused ones.
	RateLimited, RefusedRate int64
	RefusedOverCap           int64
	// RefusedName counts names that are never minted (DefaultName, .invalid,
	// IP literals, not a hostname).
	RefusedName int64
	// RefusedInCluster counts svc and cluster.local names.
	RefusedInCluster int64
	Released         int64
	// Readmitted counts released names minted again without a token.
	Readmitted int64
}

// Minter decides which names get a leaf. It holds the node's set of cached
// names, the cap over them, the global mint rate limit and the idle clock.
type Minter struct {
	leaves Leaves
	cfg    MinterConfig
	lim    *limiter

	mu       sync.Mutex
	names    map[string]time.Time // cached name -> last asked for or touched
	lower    map[string][]string  // lower-cased name -> the cached spellings of it
	pending  map[string]chan struct{}
	inFlight int // new names holding a cap slot while they wait or mint
	uncapped int // cached no-SNI names, which Cap does not count
	// released holds names released as idle, oldest first, at most Cap.
	released     map[string]time.Time
	releaseOrder []string

	minted, rateLimited, refusedRate, refusedOverCap, refusedName, refusedInCluster, releasedN, readmitted atomic.Int64
}

// NewMinter returns a minter over leaves.
func NewMinter(leaves Leaves, cfg MinterConfig) *Minter {
	cfg = cfg.withDefaults()
	return &Minter{
		leaves: leaves, cfg: cfg,
		lim:      newLimiter(cfg.Rate, cfg.Burst, cfg.MaxDelay, cfg.Now()),
		names:    map[string]time.Time{},
		lower:    map[string][]string{},
		pending:  map[string]chan struct{}{},
		released: map[string]time.Time{},
	}
}

// inClusterDomains are the cluster DNS suffixes the operator's intermediate may not sign; short names still mint.
var inClusterDomains = []string{"svc", "cluster.local"}

// neverMinted are domains with no leaf on the SNI path.
var neverMinted = append([]string{"invalid"}, inClusterDomains...)

// inCluster reports whether name is one of inClusterDomains or under one.
func inCluster(name string) bool {
	n := strings.ToLower(name)
	for _, d := range inClusterDomains {
		if n == d || strings.HasSuffix(n, "."+d) {
			return true
		}
	}
	return false
}

// Mintable reports whether name may ever get a leaf on the SNI path: a
// hostname outside the neverMinted domains. An IP literal is refused;
// IP-SAN leaves come only from the SNI-less path (NoSNIChain).
func Mintable(name string) bool {
	if !validHostname(name) {
		return false
	}
	n := strings.ToLower(name)
	for _, d := range neverMinted {
		if n == d || strings.HasSuffix(n, "."+d) {
			return false
		}
	}
	return true
}

// validHostname reports whether name is a hostname and not an IP literal.
func validHostname(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	for _, l := range strings.Split(strings.ToLower(name), ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			switch c := l[i]; {
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			default:
				return false
			}
		}
	}
	return true
}

// Get returns the leaf for a name Envoy asked for. A new name takes a cap
// slot and a rate-limit token, waiting at most MaxDelay for the token. Every
// error is a refusal.
func (m *Minter) Get(ctx context.Context, name string) (ca.Leaf, error) {
	return m.get(ctx, name, true)
}

// Adopt is Get without the rate limit, for names Envoy already holds when it
// reconnects: they were admitted once.
func (m *Minter) Adopt(ctx context.Context, name string) (ca.Leaf, error) {
	return m.get(ctx, name, false)
}

func (m *Minter) get(ctx context.Context, name string, limited bool) (ca.Leaf, error) {
	capped := true
	if nosni.IsName(name) {
		if _, ok := nosni.Parse(name); !ok || m.cfg.NoSNIChain == nil || !m.cfg.NoSNIChain(name) {
			m.refusedName.Add(1)
			return ca.Leaf{}, ErrRefusedName
		}
		limited, capped = false, false
	} else if !Mintable(name) {
		if validHostname(name) && inCluster(name) {
			m.refusedInCluster.Add(1)
			return ca.Leaf{}, ErrInClusterName
		}
		m.refusedName.Add(1)
		return ca.Leaf{}, ErrRefusedName
	}
	for {
		if err := ctx.Err(); err != nil {
			return ca.Leaf{}, err
		}
		m.mu.Lock()
		if _, ok := m.names[name]; ok {
			m.names[name] = m.cfg.Now()
			m.mu.Unlock()
			leaf, err := m.leaves.Leaf(name)
			if m.stillCached(name) {
				return leaf, err
			}
			continue // released while it was read: ask again, as a new name
		}
		if wait, ok := m.pending[name]; ok {
			// Another request is minting the same name; share its answer.
			m.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return ca.Leaf{}, ctx.Err()
			}
		}
		if capped && len(m.names)-m.uncapped+m.inFlight >= m.cfg.Cap {
			m.mu.Unlock()
			m.refusedOverCap.Add(1)
			return ca.Leaf{}, ErrOverCap
		}
		if limited && m.recentlyReleasedLocked(name) {
			// Admitted once and released only for idleness: no new token.
			limited = false
			m.readmitted.Add(1)
		}
		done := make(chan struct{})
		m.pending[name] = done
		if capped {
			m.inFlight++
		}
		m.mu.Unlock()
		return m.mint(ctx, name, limited, capped, done)
	}
}

// Admit takes a token from the mint rate limit for a new no-SNI chain, waiting as Get would but never past ctx's deadline.
func (m *Minter) Admit(ctx context.Context) error {
	return m.take(ctx)
}

// take reserves a rate-limit token and waits for it, at most MaxDelay and never past ctx's deadline.
func (m *Minter) take(ctx context.Context) error {
	wait, ok := m.lim.reserve(m.cfg.Now())
	if ok && wait > 0 {
		if d, has := ctx.Deadline(); has && m.cfg.Now().Add(wait).After(d) {
			m.lim.cancel()
			ok = false
		}
	}
	if !ok {
		m.rateLimited.Add(1)
		m.refusedRate.Add(1)
		return ErrRateLimited
	}
	if wait > 0 {
		m.rateLimited.Add(1)
		if err := m.cfg.Sleep(ctx, wait); err != nil {
			m.lim.cancel()
			return err
		}
	}
	return nil
}

func (m *Minter) mint(ctx context.Context, name string, limited, capped bool, done chan struct{}) (leaf ca.Leaf, err error) {
	cached := false
	defer func() {
		m.mu.Lock()
		if capped {
			m.inFlight--
		}
		delete(m.pending, name)
		if cached && !capped {
			m.uncapped++
		}
		if cached {
			m.names[name] = m.cfg.Now()
			lc := strings.ToLower(name)
			m.lower[lc] = append(m.lower[lc], name)
		}
		close(done)
		m.mu.Unlock()
	}()
	if limited {
		if err := m.take(ctx); err != nil {
			return ca.Leaf{}, err
		}
	}
	leaf, err = m.leaves.Leaf(name)
	if err != nil {
		return ca.Leaf{}, err
	}
	cached = true
	m.minted.Add(1)
	return leaf, nil
}

// Current returns the leaf of a cached name, renewed if it is past half its
// life. ok is false for a name that is not cached.
func (m *Minter) Current(name string) (leaf ca.Leaf, ok bool, err error) {
	m.mu.Lock()
	_, ok = m.names[name]
	m.mu.Unlock()
	if !ok {
		return ca.Leaf{}, false, nil
	}
	leaf, err = m.leaves.Leaf(name)
	if !m.stillCached(name) {
		return ca.Leaf{}, false, nil
	}
	return leaf, true, err
}

// stillCached reports whether name is still cached after a Leaf call made
// outside the lock. If Sweep released it meanwhile, that call may have minted
// the leaf again; it is dropped unless another spelling or mint still needs it.
func (m *Minter) stillCached(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.names[name]; ok {
		return true
	}
	lc := strings.ToLower(name)
	if len(m.lower[lc]) == 0 && !m.pendingSpellingLocked(lc) {
		m.leaves.Forget(name)
	}
	return false
}

func (m *Minter) pendingSpellingLocked(lc string) bool {
	for n := range m.pending {
		if strings.ToLower(n) == lc {
			return true
		}
	}
	return false
}

// Touch marks a cached name as in use, in any spelling, so it is not released as idle.
func (m *Minter) Touch(name string) {
	lc := strings.ToLower(name)
	m.mu.Lock()
	now := m.cfg.Now()
	for _, n := range m.lower[lc] {
		m.names[n] = now
	}
	m.mu.Unlock()
}

// Sweep releases the names idle for IdleAfter and returns them.
func (m *Minter) Sweep() []string {
	if m.cfg.IdleAfter < 0 {
		return nil
	}
	now := m.cfg.Now()
	m.mu.Lock()
	var gone []string
	for name, used := range m.names {
		if now.Sub(used) >= m.idleDeadline(name) {
			gone = append(gone, name)
			m.releaseLocked(name)
			m.rememberLocked(name, now)
		}
	}
	m.mu.Unlock()
	sort.Strings(gone)
	return gone
}

// idleDeadline is IdleAfter moved by up to IdleJitter either way, fixed per
// name by a hash.
func (m *Minter) idleDeadline(name string) time.Duration {
	if m.cfg.IdleJitter <= 0 {
		return m.cfg.IdleAfter
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(name))
	frac := float64(h.Sum64()%10001) / 10000 // 0..1
	return time.Duration(float64(m.cfg.IdleAfter) * (1 + m.cfg.IdleJitter*(2*frac-1)))
}

// rememberLocked records a name released as idle, dropping the oldest past Cap.
func (m *Minter) rememberLocked(name string, at time.Time) {
	if _, ok := m.released[name]; !ok {
		m.releaseOrder = append(m.releaseOrder, name)
	}
	m.released[name] = at
	for len(m.releaseOrder) > m.cfg.Cap {
		old := m.releaseOrder[0]
		m.releaseOrder = m.releaseOrder[1:]
		delete(m.released, old)
	}
}

// recentlyReleasedLocked reports and forgets a name released as idle within
// ReadmitWithin.
func (m *Minter) recentlyReleasedLocked(name string) bool {
	at, ok := m.released[name]
	if !ok {
		return false
	}
	delete(m.released, name)
	for i, n := range m.releaseOrder {
		if n == name {
			m.releaseOrder = append(m.releaseOrder[:i], m.releaseOrder[i+1:]...)
			break
		}
	}
	return m.cfg.Now().Sub(at) < m.cfg.ReadmitWithin
}

func (m *Minter) releaseLocked(name string) {
	delete(m.names, name)
	if nosni.IsName(name) {
		m.uncapped--
	}
	m.releasedN.Add(1)
	lc := strings.ToLower(name)
	m.lower[lc] = slices.DeleteFunc(m.lower[lc], func(n string) bool { return n == name })
	if len(m.lower[lc]) == 0 {
		delete(m.lower, lc)
		m.leaves.Forget(name)
	}
}

// Names returns the cached names, sorted.
func (m *Minter) Names() []string {
	m.mu.Lock()
	out := make([]string, 0, len(m.names))
	for n := range m.names {
		out = append(out, n)
	}
	m.mu.Unlock()
	sort.Strings(out)
	return out
}

// Counts returns the counters now.
func (m *Minter) Counts() Counts {
	m.mu.Lock()
	cached := len(m.names)
	m.mu.Unlock()
	return Counts{
		Cached: cached, Cap: m.cfg.Cap, Minted: m.minted.Load(),
		RateLimited: m.rateLimited.Load(), RefusedRate: m.refusedRate.Load(),
		RefusedOverCap: m.refusedOverCap.Load(), RefusedName: m.refusedName.Load(),
		RefusedInCluster: m.refusedInCluster.Load(),
		Released:         m.releasedN.Load(), Readmitted: m.readmitted.Load(),
	}
}
