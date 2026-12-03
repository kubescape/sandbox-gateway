package extproc

import (
	"github.com/kubescape/sandbox-gateway/internal/conntable"
	"github.com/kubescape/sandbox-gateway/pkg/plugin"
)

// RuleNoCachedPolicy blocks a deny pod none of whose covering policies is in
// the cache: there is nothing to evaluate it against.
const RuleNoCachedPolicy = "framework.no-cached-policy"

// input is what the decision table looks at for one request.
type input struct {
	HasEvaluator bool
	Posture      string         // from the bindings table
	Sections     int            // covering policies found in the cache
	Unresolved   int            // references missing from the cache or at another generation
	Stale        bool           // the staleness tracker's answer
	Verdict      plugin.Verdict // zero before Evaluate
}

// outcome is the table's answer.
type outcome struct {
	Block, Degraded, CallEvaluate bool
	Rule                          string
}

// decide is the decision table of the processor plan (PR 5), first match
// wins. Called before Evaluate with a zero verdict, it says whether to call
// Evaluate at all; called again with the verdict, whether to block. The fail
// posture comes from the bindings table, never from the sections.
func decide(in input) outcome {
	deny := in.Posture == conntable.PostureDeny
	switch {
	case in.Sections == 0 && in.HasEvaluator && deny:
		return outcome{Block: true, Degraded: true, Rule: RuleNoCachedPolicy}
	case in.Sections == 0:
		return outcome{Degraded: true}
	case !in.HasEvaluator:
		return outcome{Degraded: in.Stale}
	}
	v := in.Verdict
	if v.Action == plugin.ActionDeny && v.Mode == plugin.ModeEnforce {
		switch {
		case !in.Stale:
			return outcome{CallEvaluate: true, Block: true, Rule: v.Rule}
		case deny:
			return outcome{CallEvaluate: true, Block: true, Degraded: true, Rule: v.Rule}
		default: // degraded on an allow pod: recorded as would-deny
			return outcome{CallEvaluate: true, Degraded: true, Rule: v.Rule}
		}
	}
	return outcome{CallEvaluate: true, Degraded: in.Stale, Rule: v.Rule}
}
