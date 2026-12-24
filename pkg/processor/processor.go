// Package processor is the whole processor program. It decides requests with
// the rule evaluator in pkg/evaluator and records them as the capture config
// asks. A build that adds an exporter is a main package that calls Run:
//
//	func main() {
//		processor.Run(processor.Options{Registry: providers.Registry{}, Exporter: myExporter{}})
//	}
//
// The rule evaluator needs a registry; without one the build has no evaluator
// and passes every request. An evaluator registered with plugin.Register
// replaces the rule evaluator. cmd/processor is Main: the provider registry in
// pkg/providers and the logging exporter.
package processor

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/kubescape/sandbox-gateway/internal/app"
	"github.com/kubescape/sandbox-gateway/internal/captureconfig"
	"github.com/kubescape/sandbox-gateway/internal/conntable"
	"github.com/kubescape/sandbox-gateway/internal/handoff"
	"github.com/kubescape/sandbox-gateway/internal/lookup"
	"github.com/kubescape/sandbox-gateway/internal/policysource"
	"github.com/kubescape/sandbox-gateway/pkg/capture"
	"github.com/kubescape/sandbox-gateway/pkg/evaluator"
	"github.com/kubescape/sandbox-gateway/pkg/plugin"
	"github.com/kubescape/sandbox-gateway/pkg/providers"
	collogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

// Options are what a build adds to the processor.
type Options struct {
	// Registry resolves destClass and llm targets. Without one the rule
	// evaluator is not installed and the evaluator reports unavailable.
	Registry evaluator.Registry
	// Exporter receives captured transactions; nil logs one line for each.
	Exporter capture.Exporter
	// Mask builds the credential-header masking for a capture config; nil keeps the default.
	Mask func(capture.Config) capture.MaskFunc
	// Records, when set, uploads the R-L7-GW transaction records in place of
	// -otlp-endpoint's OTLP/HTTP, so a build can use its own transport and auth.
	Records func(ctx context.Context, req *collogs.ExportLogsServiceRequest) error
}

// Main is Run with the provider registry in pkg/providers.
func Main() { Run(Options{Registry: providers.Registry{}}) }

// Run parses the flags, opens the kernel tables, and serves until SIGTERM or
// an interrupt. It exits the process when it cannot start.
func Run(o Options) {
	cfg := app.Flags(flag.CommandLine)
	captureFile := flag.String("capture-config", "", "JSON capture config to record by, reloaded when it changes; empty records nothing")
	captureEvery := flag.Duration("capture-config-check", captureconfig.DefaultCheckEvery, "how often -capture-config is checked for a change")
	mapsDir := flag.String("maps-dir", conntable.DefaultDir, "directory where node-agent pins the conns and bindings maps")
	lookupSocket := flag.String("lookup-socket", lookup.DefaultSocket, "node-agent's workload lookup socket")
	lookupRefresh := flag.Duration("lookup-refresh", 5*time.Second, "ask node-agent again after a cached workload is this old")
	listenerPort := flag.Uint("listener-port", 18443, "the redirect listener's port, part of the conns key; -ports-file overrides it")
	portsFile := flag.String("ports-file", "", "the pod's blue/green color from drainctl color: its listener port, reread when it changes; empty uses -listener-port")
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(log)
	cfg.Log = log

	// Without the kernel tables no request can be attributed, so the
	// processor does not start. The lookup socket is not checked here: a
	// node-agent restart must not stop the processor, and lookups are cached.
	conns, err := conntable.Open(*mapsDir)
	if err != nil {
		log.Error("open the connection tables", "error", err)
		os.Exit(1)
	}
	cfg.Conns = conns
	if *listenerPort == 0 || *listenerPort > 65535 {
		log.Error("-listener-port is not a port", "port", *listenerPort)
		os.Exit(1)
	}
	listener := handoff.NewListener(*portsFile, uint16(*listenerPort), log)
	// A wrong listener would read another connection's entry: a configured ports file must be there and readable.
	if err := listener.LoadInitial(); err != nil {
		log.Error("read the ports file", "error", err)
		os.Exit(1)
	}
	cfg.Listener = listener.Port
	cfg.Lookup = lookup.New(*lookupSocket, *lookupRefresh, time.Now).Workload
	cfg.Evaluator = chooseEvaluator(plugin.Registered(), o.Registry)
	// The rule evaluator reads only the bodies its rules show; a registered one may read any.
	cfg.PerRouteBodies = plugin.Registered() == nil
	cfg.Providers = o.Registry
	if cfg.Evaluator == nil {
		log.Warn("no provider registry: no evaluator, every request passes")
	}
	if *captureFile != "" {
		cfg.Capture = new(atomic.Pointer[capture.Policy])
		cfg.CaptureWatch = &captureconfig.Watcher{
			Path: *captureFile, Every: *captureEvery, Target: cfg.Capture, Log: log,
			Build: func(c capture.Config) *capture.Policy { return capturePolicy(c, o.Mask) },
		}
		if err := cfg.CaptureWatch.Load(); err != nil {
			log.Error("read the capture config", "error", err)
			os.Exit(1)
		}
	}
	cfg.Exporter = o.Exporter
	cfg.RecordSender = o.Records
	if cfg.Exporter == nil {
		cfg.Exporter = capture.Log{Logger: log}
	}

	// The policy informers run with the pod's service account. The processor
	// runs as a pod and takes no kubeconfig.
	restCfg, err := rest.InClusterConfig()
	if err != nil {
		log.Error("load the in-cluster config", "error", err)
		os.Exit(1)
	}
	client, err := dynamic.NewForConfig(restCfg)
	if err != nil {
		log.Error("build the API client", "error", err)
		os.Exit(1)
	}
	cfg.Policies = policysource.New(client, time.Now)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	go listener.Run(ctx, 5*time.Second)
	if err := app.Run(ctx, *cfg); err != nil {
		log.Error("processor", "error", err)
		os.Exit(1)
	}
}

// capturePolicy prepares c with the build's masking, if any.
func capturePolicy(c capture.Config, mask func(capture.Config) capture.MaskFunc) *capture.Policy {
	if mask == nil {
		return capture.NewPolicy(c, nil)
	}
	return capture.NewPolicy(c, mask(c))
}

// chooseEvaluator picks a registered evaluator, else the rule evaluator when
// there is a registry to resolve its targets, else none.
func chooseEvaluator(registered plugin.Evaluator, r evaluator.Registry) plugin.Evaluator {
	switch {
	case registered != nil:
		return registered
	case r != nil:
		return evaluator.New(r)
	}
	return nil
}
