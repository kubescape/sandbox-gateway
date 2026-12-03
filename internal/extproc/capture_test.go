package extproc

import (
	"context"
	"strings"
	"sync"
	"testing"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"

	"github.com/kubescape/sandbox-gateway/pkg/capture"
)

type fakeExporter struct {
	mu  sync.Mutex
	txs []capture.Transaction
}

func (f *fakeExporter) Export(_ context.Context, tx capture.Transaction) {
	f.mu.Lock()
	f.txs = append(f.txs, tx)
	f.mu.Unlock()
}

func (f *fakeExporter) all() []capture.Transaction {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]capture.Transaction(nil), f.txs...)
}

// runCaptured drives one full transaction through a server with the policy.
func runCaptured(t *testing.T, p *capture.Policy) (*fakeExporter, *harness) {
	t.Helper()
	exp := &fakeExporter{}
	st, h := start(t, Config{Evaluator: allowAll(), Capture: p, Exporter: exp})
	sendHeaders(t, st, ":scheme", "https", "x-request-id", "rid-c", "authorization", "Bearer sk-secret")
	sendBody(t, st, reqBody, true)
	recv(t, st)
	must(t, st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseHeaders{
		ResponseHeaders: &extprocv3.HttpHeaders{Headers: hdrs(":status", "200", "content-type", "text/event-stream")}}}))
	recv(t, st)
	for i, c := range respSSE {
		must(t, st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseBody{
			ResponseBody: &extprocv3.HttpBody{Body: []byte(c), EndOfStream: i == len(respSSE)-1}}}))
		recv(t, st)
	}
	must(t, st.CloseSend())
	h.waitRecords(t, 1)
	return exp, h
}

func TestCaptureFullTransaction(t *testing.T) {
	exp, _ := runCaptured(t, capture.NewPolicy(capture.Config{DefaultLevel: capture.LevelFull}, nil))
	txs := exp.all()
	if len(txs) != 1 {
		t.Fatalf("%d transactions exported", len(txs))
	}
	tx := txs[0]
	if tx.ID != "rid-c" || tx.Host != "api.anthropic.com" || tx.Protocol != "https" || tx.Workload.Pod != "coder-7d9f" {
		t.Fatalf("transaction %+v", tx)
	}
	var reqHead, reqBodyGot, respHead, respBody string
	for _, f := range tx.Fragments {
		switch {
		case f.Direction == capture.Request && f.Part == capture.Headers:
			reqHead += string(f.Data)
		case f.Direction == capture.Request:
			reqBodyGot += string(f.Data)
		case f.Part == capture.Headers:
			respHead += string(f.Data)
		default:
			respBody += string(f.Data)
		}
	}
	if !strings.HasPrefix(reqHead, "POST /v1/messages\r\n") || !strings.Contains(reqHead, "Host: api.anthropic.com\r\n") {
		t.Errorf("request headers %q", reqHead)
	}
	if strings.Contains(reqHead, "sk-secret") || !strings.Contains(reqHead, "Authorization: [masked]") {
		t.Errorf("credential not masked: %q", reqHead)
	}
	if reqBodyGot != reqBody || respBody != strings.Join(respSSE, "") || !strings.HasPrefix(respHead, "200\r\n") {
		t.Errorf("bodies not recorded whole: request %d bytes, response %q", len(reqBodyGot), respBody)
	}
}

func TestCaptureLevels(t *testing.T) {
	exp, _ := runCaptured(t, capture.NewPolicy(capture.Config{DefaultLevel: capture.LevelHeaders}, nil))
	for _, f := range exp.all()[0].Fragments {
		if f.Part == capture.Body {
			t.Fatalf("body recorded at level headers: %+v", f)
		}
	}
	none, _ := runCaptured(t, capture.NewPolicy(capture.Config{
		DefaultLevel: capture.LevelFull,
		Rules:        []capture.Rule{{Host: "anthropic.com", Level: capture.LevelNone}},
	}, nil))
	if n := len(none.all()); n != 0 {
		t.Fatalf("%d transactions exported at level none", n)
	}
	off, _ := runCaptured(t, nil)
	if n := len(off.all()); n != 0 {
		t.Fatalf("%d transactions exported with no capture policy", n)
	}
}
