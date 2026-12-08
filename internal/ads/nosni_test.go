package ads

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
)

func TestANoSNINameIsMintedOnlyWhileItsChainExists(t *testing.T) {
	const name = "ip-172-30-0-30-p443.nosni.invalid"
	chains := map[string]bool{}
	clk := newClock()
	m, _ := newTestMinter(t, clk, MinterConfig{Cap: 1, Rate: 10, Burst: 1, MaxDelay: time.Millisecond,
		NoSNIChain: func(n string) bool { return chains[n] }})
	ctx := context.Background()
	if _, err := m.Get(ctx, name); !errors.Is(err, ErrRefusedName) {
		t.Fatalf("no chain: err = %v, want a refusal", err)
	}
	// Use up the cap and the rate limit's only token on the SNI path.
	if _, err := m.Get(ctx, "a.example.com"); err != nil {
		t.Fatal(err)
	}
	chains[name] = true
	leaf, err := m.Get(ctx, name)
	if err != nil {
		t.Fatalf("with its chain: %v", err)
	}
	c := leafCert(t, leaf)
	if len(c.IPAddresses) != 1 || c.IPAddresses[0].String() != "172.30.0.30" || len(c.DNSNames) != 0 {
		t.Fatalf("IP SANs %v, DNS SANs %v", c.IPAddresses, c.DNSNames)
	}
	if got := m.Counts(); got.RateLimited != 0 || got.RefusedOverCap != 0 || got.Cached != 2 {
		t.Fatalf("counts = %+v: the chain took the token and the slot, not the leaf", got)
	}
	// Negative control: an SNI name now is over the cap.
	if _, err := m.Get(ctx, "b.example.com"); !errors.Is(err, ErrOverCap) {
		t.Fatalf("an SNI name past the cap: %v", err)
	}
	// Only the exact made-up spelling, even when the hook says yes to everything.
	m2, _ := newTestMinter(t, newClock(), MinterConfig{NoSNIChain: func(string) bool { return true }})
	for _, n := range []string{"IP-172-30-0-30-P443.NOSNI.INVALID", "ip-172-30-0-30.nosni.invalid", "x.nosni.invalid", DefaultName} {
		if _, err := m2.Get(ctx, n); !errors.Is(err, ErrRefusedName) {
			t.Fatalf("%s: err = %v, want a refusal", n, err)
		}
	}
}

func TestAdmitTakesAMintToken(t *testing.T) {
	clk := newClock()
	m, _ := newTestMinter(t, clk, MinterConfig{Rate: 10, Burst: 1, MaxDelay: 150 * time.Millisecond})
	if err := m.Admit(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The next token is 100ms away: past this deadline, so refused without a wait.
	short, cancel := context.WithDeadline(context.Background(), clk.now().Add(50*time.Millisecond))
	defer cancel()
	if err := m.Admit(short); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("past the deadline: %v", err)
	}
	if len(clk.waits()) != 0 {
		t.Fatal("a refusal waited first")
	}
	if err := m.Admit(context.Background()); err != nil {
		t.Fatalf("within MaxDelay: %v", err)
	}
	if got := clk.waits(); !slices.Equal(got, []time.Duration{100 * time.Millisecond}) {
		t.Fatalf("waits = %v", got)
	}
	if err := m.Admit(context.Background()); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("past MaxDelay: %v", err)
	}
	// The SNI path shares the bucket.
	if _, err := m.Get(context.Background(), "a.example.com"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("an SNI name after the chains took the tokens: %v", err)
	}
	if c := m.Counts(); c.RateLimited != 4 || c.RefusedRate != 3 {
		t.Fatalf("counts = %+v", c)
	}
}

func TestWaitListenersAckedFollowsEnvoysAnswers(t *testing.T) {
	r := newRig(t, MinterConfig{})
	ctx := context.Background()
	if err := r.srv.WaitListenersAcked(ctx, 0); err == nil {
		t.Fatal("waited for nothing")
	}
	if _, err := r.srv.SetListeners(listener("egress", 18443)); err != nil {
		t.Fatal(err)
	}
	seq1 := r.srv.ListenerSeq()
	e := r.connect(t)
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: ListenerTypeURL})
	resp := e.next(ListenerTypeURL, time.Second)
	// Not accepted yet: the wait times out.
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if err := r.srv.WaitListenersAcked(short, seq1); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("before the ACK: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- r.srv.WaitListenersAcked(ctx, seq1) }()
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: ListenerTypeURL, ResponseNonce: resp.GetNonce()})
	if err := <-done; err != nil {
		t.Fatalf("after the ACK: %v", err)
	}

	// A refused version fails the wait for it.
	if _, err := r.srv.SetListeners(listener("egress", 18450)); err != nil {
		t.Fatal(err)
	}
	seq2 := r.srv.ListenerSeq()
	if seq2 <= seq1 {
		t.Fatalf("seq %d after %d", seq2, seq1)
	}
	go func() { done <- r.srv.WaitListenersAcked(ctx, seq2) }()
	resp = e.next(ListenerTypeURL, time.Second)
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: ListenerTypeURL, ResponseNonce: resp.GetNonce(), ErrorDetail: &statuspb.Status{Message: "bad"}})
	if err := <-done; !errors.Is(err, ErrListenersRejected) {
		t.Fatalf("after the NACK: %v", err)
	}

	// A later version accepted also answers a wait for an earlier one.
	if _, err := r.srv.SetListeners(listener("egress", 18451)); err != nil {
		t.Fatal(err)
	}
	seq3 := r.srv.ListenerSeq()
	resp = e.next(ListenerTypeURL, time.Second)
	if _, err := r.srv.SetListeners(listener("egress", 18452)); err != nil {
		t.Fatal(err)
	}
	resp4 := e.next(ListenerTypeURL, time.Second)
	go func() { done <- r.srv.WaitListenersAcked(ctx, seq3) }()
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: ListenerTypeURL, ResponseNonce: resp4.GetNonce()})
	if err := <-done; err != nil {
		t.Fatalf("a later ACK: %v", err)
	}
	_ = resp
	// Setting the same listeners again keeps the number.
	if changed, _ := r.srv.SetListeners(listener("egress", 18452)); changed || r.srv.ListenerSeq() != seq3+1 {
		t.Fatalf("unchanged listeners moved the seq to %d", r.srv.ListenerSeq())
	}
}

func TestAReconnectHoldingTheListenersAnswersTheWait(t *testing.T) {
	r := newRig(t, MinterConfig{})
	if _, err := r.srv.SetListeners(listener("egress", 18443)); err != nil {
		t.Fatal(err)
	}
	e := r.connect(t)
	e.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: ListenerTypeURL})
	held := map[string]string{}
	for _, res := range e.next(ListenerTypeURL, time.Second).GetResources() {
		held[res.GetName()] = res.GetVersion()
	}
	r2 := newRig(t, MinterConfig{})
	if _, err := r2.srv.SetListeners(listener("egress", 18443)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r2.srv.WaitListenersAcked(ctx, r2.srv.ListenerSeq()) }()
	e2 := r2.connect(t)
	e2.send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: ListenerTypeURL, InitialResourceVersions: held})
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestNoSNILeavesTakeNoSNICapSlot(t *testing.T) {
	chains := map[string]bool{"ip-172-30-0-30-p443.nosni.invalid": true, "ip-172-30-0-31-p443.nosni.invalid": true}
	m, _ := newTestMinter(t, newClock(), MinterConfig{Cap: 1, NoSNIChain: func(n string) bool { return chains[n] }})
	ctx := context.Background()
	for n := range chains {
		if _, err := m.Get(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	// Two no-SNI leaves cached; the one SNI slot is still free.
	if _, err := m.Get(ctx, "a.example.com"); err != nil {
		t.Fatalf("an SNI name with only no-SNI leaves cached: %v", err)
	}
	if _, err := m.Get(ctx, "b.example.com"); !errors.Is(err, ErrOverCap) {
		t.Fatalf("a second SNI name past a cap of 1: %v", err)
	}
	if c := m.Counts(); c.Cached != 3 {
		t.Fatalf("counts %+v", c)
	}
	// Released no-SNI leaves do not free SNI slots they never held.
	m.mu.Lock()
	for n := range chains {
		m.releaseLocked(n)
	}
	m.mu.Unlock()
	if _, err := m.Get(ctx, "b.example.com"); !errors.Is(err, ErrOverCap) {
		t.Fatalf("after releasing the no-SNI leaves: %v", err)
	}
}
