// Package app wires the processor together and runs it: the ext_proc gRPC
// server, the record outputs and the debug server. The parts that differ
// between builds, the connection table, the workload lookup and the
// evaluator, come in through Config, so a test program can run the same
// server against stubs.
package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"

	"github.com/kubescape/sandbox-gateway/internal/captureconfig"
	"github.com/kubescape/sandbox-gateway/internal/conntable"
	"github.com/kubescape/sandbox-gateway/internal/extproc"
	"github.com/kubescape/sandbox-gateway/internal/otlpemit"
	"github.com/kubescape/sandbox-gateway/internal/renumber"
	"github.com/kubescape/sandbox-gateway/internal/runutil"
	"github.com/kubescape/sandbox-gateway/internal/stale"
	"github.com/kubescape/sandbox-gateway/pkg/capture"
	"github.com/kubescape/sandbox-gateway/pkg/evaluator"
	"github.com/kubescape/sandbox-gateway/pkg/plugin"
)

// Config is everything Run needs.
type Config struct {
	Listen string // unix:///path or host:port
	Conns  conntable.Table
	// Listener is extproc.Config's.
	Listener func() uint16
	Lookup   extproc.LookupFunc
	// Evaluator decides requests; nil passes every request and reports the
	// evaluator as unavailable.
	Evaluator         plugin.Evaluator
	MaxEvaluatorCalls int
	// MaxPodRequests and MaxNodeRequests are extproc.Config's.
	MaxPodRequests, MaxNodeRequests int
	// Providers is extproc.Config.Providers: which hosts the limits cap, and their overload answers.
	Providers evaluator.Registry
	// Policies is the policy source; Run starts it. nil turns the policy
	// stage off and the health path answers 200 from the start (tests only).
	Policies   PolicySource
	StaleAfter time.Duration
	// HealthSocket serves GET /healthz/processor (decision 3); empty turns it off.
	HealthSocket string
	// PerRouteBodies declares the evaluator needs only the bodies the policies show; the node controller then streams per route.
	PerRouteBodies bool
	// NoSNINamedHost is extproc.Config's.
	NoSNINamedHost bool
	ChunkBudget    time.Duration
	Faults         extproc.Faults
	// Remove is extproc.Config.Remove; only test programs set it.
	Remove func() renumber.Filter
	// Capture and Exporter are extproc.Config's; nil Capture records nothing.
	Capture  *atomic.Pointer[capture.Policy]
	Exporter capture.Exporter
	// CaptureWatch, when set, keeps Capture current from a file; Run starts it.
	CaptureWatch *captureconfig.Watcher
	RecordsFile  string // also append records here as JSON lines
	OTLPEndpoint string
	// RecordSender, when set, uploads the OTLP records instead of OTLPEndpoint.
	RecordSender otlpemit.Sender
	DebugAddr    string
	Log          *slog.Logger
}

// PolicySource is the policy informers as Run needs them.
type PolicySource interface {
	extproc.PolicySource
	Synced() bool
	Run(ctx context.Context)
}

// DefaultHealthSocket is where the processor serves its health path.
const DefaultHealthSocket = "unix:///run/kubescape-sandbox/processor-health.sock"

// Flags registers the flags every processor build shares and returns the
// Config they fill. The caller sets Conns, Lookup and Evaluator.
func Flags(fs *flag.FlagSet) *Config {
	c := &Config{}
	fs.StringVar(&c.Listen, "listen", "unix:///run/kubescape-sandbox/extproc.sock", "gRPC listen address: unix:///path or host:port")
	fs.IntVar(&c.Faults.StallAfterChunks, "fault-stall-after-chunks", 0, "TEST ONLY: stop answering after N response chunks")
	fs.IntVar(&c.Faults.EarlyEOSAfterEvents, "fault-early-eos-after-events", 0, "TEST ONLY: end the response after N SSE events with synthetic terminal events")
	fs.DurationVar(&c.Faults.DelayRequestHeaders, "fault-delay-request-headers", 0, "TEST ONLY: wait this long before answering request headers")
	fs.DurationVar(&c.ChunkBudget, "chunk-budget", extproc.DefaultChunkBudget, "watchdog and evaluator budget: end the response fail-closed if one chunk takes longer than this, and fail a request whose evaluator call does; 0 disables the watchdog")
	fs.IntVar(&c.MaxEvaluatorCalls, "max-evaluator-calls", extproc.DefaultMaxEvaluatorCalls, "evaluator calls in flight, stuck ones included; past it a request is decided by the pod's fail posture")
	fs.IntVar(&c.MaxPodRequests, "max-pod-requests", extproc.DefaultMaxPodRequests, "inference requests in flight per pod; past it the pod's new ones are shed with the provider's overload error; 0 is no limit")
	fs.IntVar(&c.MaxNodeRequests, "max-node-requests", extproc.DefaultMaxNodeRequests, "inference requests in flight on the node; past it new ones are shed with the provider's overload error; 0 is no limit")
	fs.DurationVar(&c.StaleAfter, "stale-after", extproc.DefaultStaleAfter, "a workload's policy this long without a source makes its decisions degraded")
	fs.BoolVar(&c.NoSNINamedHost, "nosni-named-host", false, "on a TLS connection with no SNI, take a named Host as verified (Envoy sends it upstream as the SNI and checks the certificate against it); off, Host must be the destination IP")
	fs.StringVar(&c.HealthSocket, "health-socket", DefaultHealthSocket, "where to serve GET /healthz/processor: unix:///path or host:port; empty disables")
	fs.StringVar(&c.OTLPEndpoint, "otlp-endpoint", "", "OTLP/HTTP endpoint for transaction records (e.g. http://otel-collector:4318)")
	fs.StringVar(&c.RecordsFile, "records", "", "also append transaction records as JSON lines to this file")
	fs.StringVar(&c.DebugAddr, "debug-addr", "127.0.0.1:9102", "debug HTTP address; it has no authentication, so keep it on loopback; empty disables")
	return c
}

// Run serves until ctx ends, then stops the gRPC server gracefully.
func Run(ctx context.Context, c Config) error {
	if c.Log == nil {
		c.Log = slog.Default()
	}
	if c.Conns == nil {
		return errors.New("app: no connection table")
	}
	log := c.Log

	var mu sync.Mutex
	var out *json.Encoder
	if c.RecordsFile != "" {
		f, err := os.OpenFile(c.RecordsFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return fmt.Errorf("app: open records: %w", err)
		}
		defer func() { _ = f.Close() }()
		out = json.NewEncoder(f)
	}
	var otlp *otlpemit.Exporter
	switch {
	case c.RecordSender != nil:
		otlp = otlpemit.NewWithSender(c.RecordSender, os.Getenv("NODE_NAME"), os.Getenv("ACCOUNT_ID")).WithCluster(os.Getenv("CLUSTER_NAME"))
		if c.OTLPEndpoint != "" {
			log.Warn("-otlp-endpoint ignored: this build uploads the records itself", "endpoint", c.OTLPEndpoint)
		}
		log.Info("otlp export enabled through the build's sender")
	case c.OTLPEndpoint != "":
		otlp = otlpemit.New(c.OTLPEndpoint, os.Getenv("NODE_NAME"), os.Getenv("ACCOUNT_ID")).WithCluster(os.Getenv("CLUSTER_NAME"))
		log.Info("otlp export enabled", "endpoint", c.OTLPEndpoint)
	}
	if otlp != nil {
		stop, done := make(chan struct{}), make(chan struct{})
		// Return only after the last batch is sent, so a build can close its sender after Run.
		defer func() { close(stop); <-done }()
		go func() {
			otlp.Run(time.Second, stop, func(err error) { log.Warn("otlp export", "error", err) })
			close(done)
		}()
	}
	if c.StaleAfter <= 0 {
		c.StaleAfter = extproc.DefaultStaleAfter
	}
	tracker := stale.New(c.StaleAfter, time.Now)
	if c.Conns != nil {
		go tracker.Run(ctx, time.Minute, func(cgroupID uint64) (bool, error) {
			_, ok, err := c.Conns.Binding(cgroupID)
			return ok, err
		})
	}
	if c.CaptureWatch != nil {
		go c.CaptureWatch.Run(ctx)
	}
	var policies extproc.PolicySource
	if c.Policies != nil {
		policies = c.Policies
		go c.Policies.Run(ctx)
	}
	if b := extproc.HeaderAnswerBudget(c.ChunkBudget); b > extproc.MessageTimeout {
		return fmt.Errorf("app: -chunk-budget %v lets an answer to headers take %v, over Envoy's %v message_timeout", c.ChunkBudget, b, extproc.MessageTimeout)
	}
	srv := extproc.New(extproc.Config{
		Policies:          policies,
		Stale:             tracker,
		Evaluator:         c.Evaluator,
		MaxEvaluatorCalls: c.MaxEvaluatorCalls,
		MaxPodRequests:    c.MaxPodRequests,
		MaxNodeRequests:   c.MaxNodeRequests,
		Providers:         c.Providers,
		Conns:             c.Conns,
		Listener:          c.Listener,
		Lookup:            c.Lookup,
		Faults:            c.Faults,
		Remove:            c.Remove,
		Capture:           c.Capture,
		Exporter:          c.Exporter,
		ChunkBudget:       c.ChunkBudget,
		NoSNINamedHost:    c.NoSNINamedHost,
		Log:               log,
		Emit: func(r extproc.Record) {
			log.Info("transaction", "record", r)
			if otlp != nil {
				otlp.Add(time.Now(), r.C7().Attrs())
			}
			if out != nil {
				mu.Lock()
				_ = out.Encode(r)
				mu.Unlock()
			}
		},
	})
	runutil.ServeDebug(c.DebugAddr, func() any {
		s := stats(srv, c.Evaluator)
		if c.CaptureWatch != nil {
			s["captureConfig"] = c.CaptureWatch.Stats()
		}
		if r, ok := c.Conns.(conntable.RepinCounter); ok {
			s["connTableRepins"] = r.Repins()
		}
		return s
	})
	if c.HealthSocket != "" {
		hl, err := runutil.Listen(c.HealthSocket)
		if err != nil {
			return fmt.Errorf("app: health socket: %w", err)
		}
		hs := &http.Server{Handler: health(srv, c.Evaluator, c.Policies, c.PerRouteBodies), ReadHeaderTimeout: 5 * time.Second}
		go func() { _ = hs.Serve(hl) }()
		go func() { <-ctx.Done(); _ = hs.Close() }()
	}
	if c.Faults != (extproc.Faults{}) {
		log.Warn("fault injection enabled", "stall_after_chunks", c.Faults.StallAfterChunks, "early_eos_after_events", c.Faults.EarlyEOSAfterEvents, "delay_request_headers", c.Faults.DelayRequestHeaders)
	}

	lis, err := runutil.Listen(c.Listen)
	if err != nil {
		return fmt.Errorf("app: listen: %w", err)
	}
	g := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(g, srv)
	stopped := make(chan struct{})
	go func() {
		<-ctx.Done()
		g.GracefulStop()
		close(stopped)
	}()
	log.Info("processor listening", "addr", c.Listen, "evaluator", EvaluatorState(c.Evaluator))
	err = g.Serve(lis)
	if ctx.Err() != nil {
		<-stopped // grpc-go v1.85 Serve already waits for GracefulStop; keep the order explicit
	}
	// Records still waiting for an observer go out before the outputs close.
	srv.FlushJoins()
	return err
}

// EvaluatorState is "available" when the build has an evaluator and
// "unavailable" when it has none.
func EvaluatorState(e plugin.Evaluator) string {
	if e == nil {
		return "unavailable"
	}
	return "available"
}

// health serves GET /healthz/processor (decision 3): 503 until the policy
// informers have synced once, then 200 with the evaluator state and the
// counters the node controller reads. Shedding never fails it.
func health(srv *extproc.Server, e plugin.Evaluator, p PolicySource, perRoute bool) http.Handler {
	bodies := "all"
	if perRoute {
		bodies = "per-route"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz/processor", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("content-type", "application/json")
		if p != nil && !p.Synced() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{"reason": "policy informers have not synced"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"evaluator":           EvaluatorState(e),
			"degradedDecisions":   srv.DegradedDecisions(),
			"stuckEvaluatorCalls": srv.StuckEvaluatorCalls(),
			"overloaded":          srv.Overloaded(),
			"nodeLimitSheds":      srv.NodeLimitSheds(),
			"podLimitSheds":       srv.PodLimitSheds(),
			"bodies":              bodies,
		})
	})
	return mux
}

// stats is what the debug server's /stats answers.
func stats(srv *extproc.Server, e plugin.Evaluator) map[string]any {
	return map[string]any{
		"active": srv.Active.Load(), "total": srv.Total.Load(),
		"evaluator": EvaluatorState(e), "stuckEvaluatorCalls": srv.StuckEvaluatorCalls(),
		"degradedDecisions": srv.DegradedDecisions(), "nodeLimitSheds": srv.NodeLimitSheds(), "podLimitSheds": srv.PodLimitSheds(),
	}
}
