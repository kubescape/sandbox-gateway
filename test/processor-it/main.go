// Command processor-it is the processor for the integration stack. It runs
// the same server as cmd/processor, but against an in-memory connection table
// and workload lookup, because the stack has no eBPF redirect and no
// node-agent: Envoy sees the test client's own address.
//
// By default every connection belongs to one fixed bound pod. With
// -reject-all no connection is in the table, so every request is refused.
// With -policies the policy objects come from a YAML file instead of an API
// server, and the stub pod is covered by all of them.
// With -evaluator a test evaluator is registered that denies requests for
// the model "denied-model", in the mode -mode gives; -open-evaluator runs the
// rule evaluator of pkg/evaluator on the -policies instead. With -remove-first-tool
// the first tool or function call of each streamed response is removed and
// the items after it renumbered, for the SDK job.
package main

import (
	"context"
	"flag"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/kubescape/sandbox-gateway/internal/app"
	"github.com/kubescape/sandbox-gateway/internal/conntable"
	"github.com/kubescape/sandbox-gateway/internal/lookup"
	"github.com/kubescape/sandbox-gateway/internal/policysource"
	"github.com/kubescape/sandbox-gateway/internal/renumber"
	"github.com/kubescape/sandbox-gateway/internal/streamfmt"
	"github.com/kubescape/sandbox-gateway/pkg/evaluator"
	"github.com/kubescape/sandbox-gateway/pkg/plugin"
	"github.com/kubescape/sandbox-gateway/pkg/providers"
)

const cgroup = 4242

// stubTable answers every address with one connection, or none.
type stubTable struct {
	posture   string
	rejectAll bool
}

func (s stubTable) Conn(conntable.Key) (conntable.Conn, bool, error) {
	if s.rejectAll {
		return conntable.Conn{}, false, nil
	}
	return conntable.Conn{CgroupID: cgroup, PID: 1, BindingID: 1,
		OrigDst: netip.MustParseAddrPort("192.0.2.10:443")}, true, nil
}

func (s stubTable) Binding(id uint64) (conntable.Binding, bool, error) {
	if id != cgroup {
		return conntable.Binding{}, false, nil
	}
	return conntable.Binding{BindingID: 1, Posture: s.posture}, true, nil
}

// stubLookup names one fixed workload, covered by refs.
func stubLookup(refs []plugin.PolicyRef) func(context.Context, uint64) (lookup.Workload, time.Time, error) {
	return func(context.Context, uint64) (lookup.Workload, time.Time, error) {
		w := lookup.Workload{Namespace: "it", Pod: "it-pod", Container: "main", BindingID: 1}
		w.Controller.Kind, w.Controller.Name = "Deployment", "it"
		for _, r := range refs {
			w.Policies = append(w.Policies, lookup.PolicyRef{UID: r.UID, Generation: r.Generation})
		}
		return w, time.Time{}, nil
	}
}

// firstTool returns a filter that removes the first tool or function call
// item of one response.
func firstTool() renumber.Filter {
	done := false
	return func(it streamfmt.Item) bool {
		if done || (it.Kind != "tool_use" && it.Kind != "function" && it.Kind != "function_call") {
			return false
		}
		done = true
		return true
	}
}

func main() {
	cfg := app.Flags(flag.CommandLine)
	posture := flag.String("posture", conntable.PostureAllow, "fail posture of the stub pod: allow or deny")
	rejectAll := flag.Bool("reject-all", false, "no connection is in the table, so every request is refused")
	withEvaluator := flag.Bool("evaluator", false, "register a test evaluator that denies the model "+deniedModel)
	openEvaluator := flag.Bool("open-evaluator", false, "run the rule evaluator of pkg/evaluator on the policies")
	mode := flag.String("mode", plugin.ModeEnforce, "mode of the test evaluator's verdicts: audit or enforce")
	removeFirstTool := flag.Bool("remove-first-tool", false, "remove the first tool or function call item of each streamed response")
	perRoute := flag.Bool("per-route-bodies", false, "declare that the test evaluator needs only the bodies the policies show")
	policiesFile := flag.String("policies", "", "YAML file of policy objects to use instead of an API server; they all cover the stub pod")
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(log)
	cfg.Log = log
	cfg.Conns = stubTable{posture: *posture, rejectAll: *rejectAll}
	var refs []plugin.PolicyRef
	if *policiesFile != "" {
		static, err := policysource.LoadStatic(*policiesFile)
		if err != nil {
			log.Error("load the policies", "error", err)
			os.Exit(1)
		}
		cfg.Policies, refs = static, static.Refs()
	}
	cfg.Lookup = stubLookup(refs)
	cfg.PerRouteBodies = *perRoute
	cfg.Providers = providers.Registry{}
	if *removeFirstTool {
		cfg.Remove = firstTool
	}
	switch {
	case *openEvaluator:
		cfg.Evaluator = evaluator.New(providers.Registry{})
	case *withEvaluator:
		plugin.Register(testEvaluator{mode: *mode})
		cfg.Evaluator = plugin.Registered()
	}
	log.Warn("integration test build: stub connection table and lookup",
		"reject_all", *rejectAll, "posture", *posture, "evaluator", *withEvaluator, "open_evaluator", *openEvaluator, "mode", *mode,
		"remove_first_tool", *removeFirstTool)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if err := app.Run(ctx, *cfg); err != nil {
		log.Error("processor", "error", err)
		os.Exit(1)
	}
}
