package extproc

import (
	"net/http"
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
	// OverloadedFor is how long the processor reports overloaded after it sheds a request.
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

// ShedRequests is the number of requests shed so far.
func (s *Server) ShedRequests() int64 { return s.shed.Load() }

// Overloaded reports whether a request was shed within OverloadedFor.
func (s *Server) Overloaded() bool {
	last := s.lastShed.Load()
	return last != 0 && time.Since(time.Unix(0, last)) < OverloadedFor
}

// shedResponse refuses a request over a limit with the provider's overload answer.
func (s *Server) shedResponse(t *txn, reason string) *extprocv3.ProcessingResponse {
	s.shed.Add(1)
	s.lastShed.Store(time.Now().UnixNano())
	t.rec.Ended, t.rec.ShedReason = "shed", reason
	t.rec.Verdict = &Verdict{Action: plugin.ActionDeny, Mode: plugin.ModeEnforce, Rule: "framework.shed-" + strings.ReplaceAll(reason, "_", "-")}
	overload := s.cfg.Overload
	if overload == nil {
		overload = func(host string) (int, http.Header, []byte) { return evaluator.OverloadResponse(nil, host) }
	}
	st, h, body := overload(t.rec.Authority)
	return immediate(&extprocv3.ImmediateResponse{
		Status:  &typev3.HttpStatus{Code: typev3.StatusCode(st)}, //nolint:gosec // an HTTP status
		Headers: headerMutation(h),
		Body:    body,
		Details: "sandbox_gateway_shed_" + reason,
	}, s.auditMeta(t))
}
