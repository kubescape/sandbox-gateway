package extproc

import (
	"strings"
	"sync"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"

	"github.com/kubescape/sandbox-gateway/pkg/evaluator"
	"github.com/kubescape/sandbox-gateway/pkg/plugin"
)

// Defaults of the transaction limits.
const (
	DefaultMaxPodRequests  = 64
	DefaultMaxNodeRequests = 1024
	// OverloadedFor is how long the processor reports overloaded after it sheds a request at the node limit.
	OverloadedFor = 30 * time.Second
)

// Why a request was shed.
const (
	ShedPodLimit  = "pod_limit"
	ShedNodeLimit = "node_limit"
)

// limits caps the transactions in flight, per pod binding and on the node. A
// limit of 0 or less is no limit.
type limits struct {
	maxPod, maxNode int
	mu              sync.Mutex
	pods            map[uint32]int
	node            int
}

func newLimits(maxPod, maxNode int) *limits {
	return &limits{maxPod: maxPod, maxNode: maxNode, pods: map[uint32]int{}}
}

// acquire takes a slot for one transaction of the pod, or says which limit is full.
func (l *limits) acquire(pod uint32) (shedReason string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.maxPod > 0 && l.pods[pod] >= l.maxPod:
		return ShedPodLimit
	case l.maxNode > 0 && l.node >= l.maxNode:
		return ShedNodeLimit
	}
	l.pods[pod]++
	l.node++
	return ""
}

func (l *limits) release(pod uint32) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pods[pod]--; l.pods[pod] <= 0 {
		delete(l.pods, pod)
	}
	l.node--
}

// PodLimitSheds and NodeLimitSheds count the requests shed at each limit so far.
func (s *Server) PodLimitSheds() int64  { return s.podSheds.Load() }
func (s *Server) NodeLimitSheds() int64 { return s.nodeSheds.Load() }

// Overloaded reports whether a request was shed at the node limit within
// OverloadedFor. A pod at its own limit is not the node overloaded.
func (s *Server) Overloaded() bool {
	last := s.lastNodeShed.Load()
	return last != 0 && time.Since(time.Unix(0, last)) < OverloadedFor
}

// capped says whether the request counts against the limits: an inference
// request, not a WebSocket upgrade. Long-lived streams to other hosts would
// otherwise hold a pod's slots while using none of the inference path.
func (s *Server) capped(t *txn, h map[string]string) bool {
	if t.rec.WebSocket != nil || strings.EqualFold(h["upgrade"], "websocket") {
		return false
	}
	_, ok := evaluator.ProviderOf(s.cfg.Providers, t.rec.Authority)
	return ok
}

// shedResponse refuses a request over a limit with the provider's overload answer.
func (s *Server) shedResponse(t *txn, reason string) *extprocv3.ProcessingResponse {
	if reason == ShedNodeLimit {
		s.nodeSheds.Add(1)
		s.lastNodeShed.Store(time.Now().UnixNano())
	} else {
		s.podSheds.Add(1)
	}
	t.rec.Ended, t.rec.ShedReason = "shed", reason
	t.rec.Verdict = &Verdict{Action: plugin.ActionDeny, Mode: plugin.ModeEnforce, Rule: "framework.shed-" + strings.ReplaceAll(reason, "_", "-")}
	st, h, body := evaluator.OverloadResponse(s.cfg.Providers, t.rec.Authority)
	return immediate(&extprocv3.ImmediateResponse{
		Status:  &typev3.HttpStatus{Code: typev3.StatusCode(st)}, //nolint:gosec // an HTTP status
		Headers: headerMutation(h),
		Body:    body,
		Details: "sandbox_gateway_shed_" + reason,
	}, s.auditMeta(t))
}
