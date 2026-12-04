package extproc

import (
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"

	"github.com/kubescape/sandbox-gateway/internal/conntable"
	"github.com/kubescape/sandbox-gateway/pkg/evaluator"
	"github.com/kubescape/sandbox-gateway/pkg/providers"
)

// otherSource is a second pod, binding 13, on the same node.
const otherSource = "10.0.0.6:5151"

func twoPods() *fakeTable {
	tb := newTable()
	k, _ := conntable.ParseKey(otherSource)
	tb.conns[k] = conntable.Conn{CgroupID: 4712, PID: 98, BindingID: 13, OrigDst: netip.MustParseAddrPort("160.79.104.10:443")}
	tb.bindings[4712] = conntable.Binding{BindingID: 13, Posture: conntable.PostureAllow}
	return tb
}

func shapedOverload(host string) (int, http.Header, []byte) {
	return evaluator.OverloadResponse(providers.Registry{}, host)
}

func admitted(t *testing.T, r *extprocv3.ProcessingResponse) {
	t.Helper()
	if r.GetImmediateResponse() != nil {
		t.Fatalf("shed, want admitted: %v", r)
	}
}

func shed(t *testing.T, r *extprocv3.ProcessingResponse, status int32, body string) {
	t.Helper()
	im := r.GetImmediateResponse()
	if im == nil || int32(im.GetStatus().GetCode()) != status || !strings.Contains(string(im.GetBody()), body) {
		t.Fatalf("got %v, want an immediate %d with %q", r, status, body)
	}
}

func TestPodLimitShedsWithTheProviderShape(t *testing.T) {
	first, h := start(t, Config{Conns: twoPods(), MaxPodRequests: 1, Overload: shapedOverload})
	if h.srv.Overloaded() {
		t.Fatal("overloaded before any request was shed")
	}
	admitted(t, headersFrom(t, first, testSource))

	shed(t, headersFrom(t, h.stream(t), testSource), 529, `"type":"overloaded_error"`)
	rec := h.waitRecords(t, 1)[0]
	if rec.Ended != "shed" || rec.ShedReason != ShedPodLimit || rec.Verdict == nil || rec.Verdict.Rule != "framework.shed-pod-limit" || rec.Identity == nil {
		t.Fatalf("record: %+v", rec)
	}
	if !h.srv.Overloaded() || h.srv.ShedRequests() != 1 {
		t.Fatalf("overloaded=%v shed=%d", h.srv.Overloaded(), h.srv.ShedRequests())
	}

	// Another pod is not held back by the first one's limit.
	admitted(t, headersFrom(t, h.stream(t), otherSource))

	// The slot comes back when the transaction ends.
	must(t, first.CloseSend())
	h.waitRecords(t, 2)
	deadline := time.Now().Add(3 * time.Second)
	for {
		r := headersFrom(t, h.stream(t), testSource)
		if r.GetImmediateResponse() == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the slot was not released when the transaction ended")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestNodeLimitSheds(t *testing.T) {
	first, h := start(t, Config{Conns: twoPods(), MaxNodeRequests: 1, Overload: shapedOverload})
	admitted(t, headersFrom(t, first, testSource))
	shed(t, headersFrom(t, h.stream(t), otherSource), 529, `"type":"overloaded_error"`)
	if rec := h.waitRecords(t, 1)[0]; rec.ShedReason != ShedNodeLimit {
		t.Fatalf("record: %+v", rec)
	}
}

func TestShedWithoutShapesIsAGeneric503(t *testing.T) {
	first, h := start(t, Config{MaxPodRequests: 1})
	admitted(t, headersFrom(t, first, testSource))
	shed(t, headersFrom(t, h.stream(t), testSource), http.StatusServiceUnavailable, "sandbox_gateway_overloaded")
}

func TestRejectedRequestsTakeNoSlot(t *testing.T) {
	first, h := start(t, Config{MaxNodeRequests: 1})
	wantRejected(t, headersFrom(t, first, "10.0.0.9:1"), h, "no_connection_entry")
	admitted(t, headersFrom(t, h.stream(t), testSource))
}

func TestOverloadedWindow(t *testing.T) {
	s := New(Config{})
	s.lastShed.Store(time.Now().Add(-OverloadedFor + time.Second).UnixNano())
	if !s.Overloaded() {
		t.Error("a request shed within the window must report overloaded")
	}
	s.lastShed.Store(time.Now().Add(-OverloadedFor - time.Second).UnixNano())
	if s.Overloaded() {
		t.Error("a request shed before the window must not")
	}
}
