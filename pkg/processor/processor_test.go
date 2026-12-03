package processor

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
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

func TestReadCaptureConfigRefusesTypos(t *testing.T) {
	dir := t.TempDir()
	for name, doc := range map[string]string{
		"ok.json":    `{"defaultLevel":"headers"}`,
		"typo.json":  `{"default_level":"full"}`,
		"level.json": `{"defaultLevel":"header"}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if c, err := readCaptureConfig(filepath.Join(dir, "ok.json")); err != nil || c.DefaultLevel != "headers" {
		t.Fatalf("ok: %+v %v", c, err)
	}
	for _, bad := range []string{"typo.json", "level.json", "missing.json"} {
		if _, err := readCaptureConfig(filepath.Join(dir, bad)); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
}
