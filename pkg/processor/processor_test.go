package processor

import (
	"context"
	"io"
	"net/http"
	"testing"

	"github.com/kubescape/sandbox-gateway/internal/app"
	"github.com/kubescape/sandbox-gateway/pkg/evaluator"
	"github.com/kubescape/sandbox-gateway/pkg/plugin"
)

type registry struct{}

func (registry) Endpoint(string) (evaluator.Endpoint, bool)       { return evaluator.Endpoint{}, false }
func (registry) PathModel(string, string) (string, bool)          { return "", false }
func (registry) ModelSpellings(_, _, m string) ([]string, string) { return []string{m}, "" }

type registered struct{ plugin.Evaluator }

func (registered) Classify(string, string, io.Reader) (string, string, bool) { return "", "", false }
func (registered) Evaluate(context.Context, plugin.Request) plugin.Verdict   { return plugin.Verdict{} }
func (registered) DenyResponse(string, plugin.Verdict) (int, http.Header, []byte) {
	return 403, nil, nil
}
func (registered) StreamError(string, string) []byte { return nil }

func TestChooseEvaluator(t *testing.T) {
	if e := chooseEvaluator(nil, nil); e != nil || app.EvaluatorState(e) != "unavailable" {
		t.Errorf("no registry: got %T, want no evaluator", e)
	}
	e := chooseEvaluator(nil, registry{})
	if _, ok := e.(*evaluator.Evaluator); !ok || app.EvaluatorState(e) != "available" {
		t.Errorf("with a registry: got %T, want the rule evaluator", e)
	}
	r := registered{}
	if e := chooseEvaluator(r, registry{}); e != plugin.Evaluator(r) {
		t.Errorf("a registered evaluator was not used: %T", e)
	}
}
