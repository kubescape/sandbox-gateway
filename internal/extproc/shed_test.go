package extproc

import (
	"context"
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

// unshaped knows one model provider host and no overload shape.
type unshaped struct{}

func (unshaped) Endpoint(host string) (evaluator.Endpoint, bool) {
	return evaluator.Endpoint{Provider: "p"}, host == "api.anthropic.com"
}
func (unshaped) PathModel(string, string) (string, bool)          { return "", false }
func (unshaped) ModelSpellings(_, _, m string) ([]string, string) { return []string{m}, "" }

// headersTo sends request headers from addr to host, with extra headers, and returns the answer.
func headersTo(t *testing.T, st extprocv3.ExternalProcessor_ProcessClient, addr, host string, kv ...string) *extprocv3.ProcessingResponse {
	t.Helper()
	must(t, st.Send(&extprocv3.ProcessingRequest{
		Attributes: srcAttrs(addr),
		Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{
			Headers: hdrs(append([]string{":method", "POST", ":path", "/v1/messages", ":authority", host}, kv...)...)}}}))
	return recv(t, st)
}

// eventually waits for the pod's next request to be admitted.
func eventually(t *testing.T, h *harness, why string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for headersFrom(t, h.stream(t), testSource).GetImmediateResponse() != nil {
		if time.Now().After(deadline) {
			t.Fatal(why)
		}
		time.Sleep(10 * time.Millisecond)
	}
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
	first, h := start(t, Config{Conns: twoPods(), MaxPodRequests: 1, Providers: providers.Registry{}})
	admitted(t, headersFrom(t, first, testSource))

	shed(t, headersFrom(t, h.stream(t), testSource), 529, `"type":"overloaded_error"`)
	rec := h.waitRecords(t, 1)[0]
	if rec.Ended != "shed" || rec.ShedReason != ShedPodLimit || rec.Verdict == nil || rec.Verdict.Rule != "framework.shed-pod-limit" || rec.Identity == nil {
		t.Fatalf("record: %+v", rec)
	}
	// One pod at its own limit is not the node overloaded.
	if h.srv.Overloaded() || h.srv.PodLimitSheds() != 1 || h.srv.NodeLimitSheds() != 0 {
		t.Fatalf("overloaded=%v pod=%d node=%d", h.srv.Overloaded(), h.srv.PodLimitSheds(), h.srv.NodeLimitSheds())
	}

	// Another pod is not held back by the first one's limit.
	admitted(t, headersFrom(t, h.stream(t), otherSource))

	// The slot comes back when the transaction ends.
	must(t, first.CloseSend())
	h.waitRecords(t, 2)
	eventually(t, h, "the slot was not released when the transaction ended")
}

func TestACancelledStreamFreesItsSlot(t *testing.T) {
	_, h := start(t, Config{MaxPodRequests: 1, Providers: providers.Registry{}})
	ctx, cancel := context.WithCancel(context.Background())
	held, err := h.client.Process(ctx)
	must(t, err)
	admitted(t, headersFrom(t, held, testSource))
	shed(t, headersFrom(t, h.stream(t), testSource), 529, "overloaded_error")
	cancel()
	eventually(t, h, "the slot was not released when the stream was cancelled")
}

func TestOnlyInferenceRequestsAreCapped(t *testing.T) {
	first, h := start(t, Config{MaxPodRequests: 1, Providers: providers.Registry{}})
	admitted(t, headersFrom(t, first, testSource))
	// The pod is at its limit; a WebSocket and a request to another host still go through.
	admitted(t, headersTo(t, h.stream(t), testSource, "api.anthropic.com", "upgrade", "websocket", "connection", "upgrade"))
	admitted(t, headersTo(t, h.stream(t), testSource, "mcp.example.com"))
	shed(t, headersFrom(t, h.stream(t), testSource), 529, "overloaded_error")
}

func TestSecondHeadersOnOneStreamTakeNoSecondSlot(t *testing.T) {
	st, _ := start(t, Config{MaxPodRequests: 1, Providers: providers.Registry{}})
	admitted(t, headersFrom(t, st, testSource))
	admitted(t, headersFrom(t, st, testSource))
}

func TestNodeLimitSheds(t *testing.T) {
	first, h := start(t, Config{Conns: twoPods(), MaxNodeRequests: 1, Providers: providers.Registry{}})
	if h.srv.Overloaded() {
		t.Fatal("overloaded before any request was shed")
	}
	admitted(t, headersFrom(t, first, testSource))
	shed(t, headersFrom(t, h.stream(t), otherSource), 529, `"type":"overloaded_error"`)
	if rec := h.waitRecords(t, 1)[0]; rec.ShedReason != ShedNodeLimit {
		t.Fatalf("record: %+v", rec)
	}
	if !h.srv.Overloaded() || h.srv.NodeLimitSheds() != 1 || h.srv.PodLimitSheds() != 0 {
		t.Fatalf("overloaded=%v pod=%d node=%d", h.srv.Overloaded(), h.srv.PodLimitSheds(), h.srv.NodeLimitSheds())
	}
}

func TestShedWithoutShapesIsAGeneric503(t *testing.T) {
	first, h := start(t, Config{MaxPodRequests: 1, Providers: unshaped{}})
	admitted(t, headersFrom(t, first, testSource))
	shed(t, headersFrom(t, h.stream(t), testSource), http.StatusServiceUnavailable, "sandbox_gateway_overloaded")
}

func TestRejectedRequestsTakeNoSlot(t *testing.T) {
	first, h := start(t, Config{MaxNodeRequests: 1, Providers: providers.Registry{}})
	wantRejected(t, headersFrom(t, first, "10.0.0.9:1"), h, "no_connection_entry")
	admitted(t, headersFrom(t, h.stream(t), testSource))
}

func TestOverloadedWindow(t *testing.T) {
	s := New(Config{})
	s.lastNodeShed.Store(time.Now().Add(-OverloadedFor + time.Second).UnixNano())
	if !s.Overloaded() {
		t.Error("a request shed within the window must report overloaded")
	}
	s.lastNodeShed.Store(time.Now().Add(-OverloadedFor - time.Second).UnixNano())
	if s.Overloaded() {
		t.Error("a request shed before the window must not")
	}
}

// A shed is told apart from a policy block by its rule and gateway.shed_reason.
func TestShedInTheVerdictRecord(t *testing.T) {
	first, h := start(t, Config{MaxPodRequests: 1, Providers: providers.Registry{}})
	admitted(t, headersFrom(t, first, testSource))
	headersFrom(t, h.stream(t), testSource)
	c7 := h.waitRecords(t, 1)[0].C7()
	if c7.Verdict != "deny" || c7.Rule != "framework.shed-pod-limit" || c7.DestinationState != "blocked" || c7.Gateway["shed_reason"] != ShedPodLimit {
		t.Fatalf("C7 record: %+v", c7)
	}
}

// The slot goes back to the binding that took it, even if a later set of
// headers on the stream names another.
func TestTheSlotGoesBackToItsOwnBinding(t *testing.T) {
	first, h := start(t, Config{Conns: twoPods(), MaxPodRequests: 1, Providers: providers.Registry{}})
	admitted(t, headersFrom(t, first, testSource))
	admitted(t, headersFrom(t, first, otherSource))
	must(t, first.CloseSend())
	h.waitRecords(t, 1)
	eventually(t, h, "the first binding's slot was not released")
}
