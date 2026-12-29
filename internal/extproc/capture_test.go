package extproc

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"

	"github.com/kubescape/sandbox-gateway/pkg/capture"
	"github.com/kubescape/sandbox-gateway/pkg/evaluator"
)

type fakeExporter struct {
	mu   sync.Mutex
	txs  []capture.Transaction
	ctxs []context.Context
}

func (f *fakeExporter) Export(ctx context.Context, tx capture.Transaction) {
	f.mu.Lock()
	f.txs = append(f.txs, tx)
	f.ctxs = append(f.ctxs, ctx)
	f.mu.Unlock()
}

func (f *fakeExporter) all() []capture.Transaction {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]capture.Transaction(nil), f.txs...)
}

// live holds p as the server's capture policy.
func live(p *capture.Policy) *atomic.Pointer[capture.Policy] {
	a := new(atomic.Pointer[capture.Policy])
	a.Store(p)
	return a
}

// runCaptured drives one full transaction through a server with the policy.
func runCaptured(t *testing.T, p *capture.Policy) (*fakeExporter, *harness) {
	t.Helper()
	exp := &fakeExporter{}
	st, h := start(t, Config{Evaluator: allowAll(), Capture: live(p), Exporter: exp})
	sendHeaders(t, st, ":scheme", "https", "x-request-id", "rid-c", "authorization", "Bearer fake-token-for-tests")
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
	if !strings.HasPrefix(reqHead, "POST /v1/messages HTTP/1.1\r\n") || !strings.Contains(reqHead, "Host: api.anthropic.com\r\n") {
		t.Errorf("request headers %q", reqHead)
	}
	if strings.Contains(reqHead, "fake-token-for-tests") || !strings.Contains(reqHead, "Authorization: [masked]") {
		t.Errorf("credential not masked: %q", reqHead)
	}
	if reqBodyGot != reqBody || respBody != strings.Join(respSSE, "") || !strings.HasPrefix(respHead, "HTTP/1.1 200 OK\r\n") {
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

// A request the policy stage blocks is not captured at all.
func TestCaptureSkipsRequestsBlockedBeforeTheBody(t *testing.T) {
	exp := &fakeExporter{}
	// A deny pod with nothing cached is refused at the headers.
	_, h := start(t, Config{Evaluator: allowAll(), Policies: policies(),
		Capture: live(capture.NewPolicy(capture.Config{DefaultLevel: capture.LevelFull}, nil)), Exporter: exp})
	if _, blocked := oneRequest(t, h, "api.openai.com"); !blocked {
		t.Fatal("not blocked")
	}
	if rec := h.waitRecords(t, 1)[0]; rec.Verdict.Rule != RuleNoCachedPolicy {
		t.Fatalf("record: %+v", rec)
	}
	if n := len(exp.all()); n != 0 {
		t.Fatalf("%d transactions exported for a request blocked at the headers", n)
	}
}

// With no exporter nothing is recorded, so nothing is buffered.
func TestCaptureNeedsAnExporter(t *testing.T) {
	var masked int
	var mu sync.Mutex
	p := capture.NewPolicy(capture.Config{DefaultLevel: capture.LevelFull}, func(_, v string) string {
		mu.Lock()
		masked++
		mu.Unlock()
		return v
	})
	st, h := start(t, Config{Evaluator: allowAll(), Capture: live(p)})
	sendHeaders(t, st, "x-request-id", "rid-n")
	sendBody(t, st, reqBody, true)
	recv(t, st)
	must(t, st.CloseSend())
	h.waitRecords(t, 1)
	mu.Lock()
	defer mu.Unlock()
	if masked != 0 {
		t.Fatalf("headers recorded with no exporter (%d mask calls)", masked)
	}
}

func TestCaptureBodiesEndingInTrailers(t *testing.T) {
	exp := &fakeExporter{}
	st, h := start(t, Config{Evaluator: allowAll(), Exporter: exp,
		Capture: live(capture.NewPolicy(capture.Config{DefaultLevel: capture.LevelFull}, nil))})
	sendHeaders(t, st, ":scheme", "https", "x-request-id", "rid-t")
	sendBody(t, st, reqBody, false)
	sendTrailers(t, st)
	recv(t, st)
	recv(t, st)
	must(t, st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseHeaders{
		ResponseHeaders: &extprocv3.HttpHeaders{Headers: hdrs(":status", "200")}}}))
	recv(t, st)
	must(t, st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseBody{
		ResponseBody: &extprocv3.HttpBody{Body: []byte("partial")}}}))
	recv(t, st)
	must(t, st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseTrailers{
		ResponseTrailers: &extprocv3.HttpTrailers{}}}))
	recv(t, st)
	must(t, st.CloseSend())
	h.waitRecords(t, 1)
	txs := exp.all()
	if len(txs) != 1 {
		t.Fatalf("%d transactions", len(txs))
	}
	ended := map[capture.Direction]bool{}
	for _, f := range txs[0].Fragments {
		if f.Part == capture.Body && f.EndOfStream {
			if len(f.Data) != 0 {
				t.Errorf("%s end-of-stream fragment carries %q", f.Direction, f.Data)
			}
			ended[f.Direction] = true
		}
	}
	if !ended[capture.Request] || !ended[capture.Response] {
		t.Fatalf("no empty end-of-stream fragment per direction: %+v", txs[0].Fragments)
	}
}

// The exporter's context outlives the stream that produced the transaction.
func TestExportContextNotCancelled(t *testing.T) {
	exp, _ := runCaptured(t, capture.NewPolicy(capture.Config{DefaultLevel: capture.LevelHeaders}, nil))
	time.Sleep(50 * time.Millisecond) // the handler has returned
	exp.mu.Lock()
	defer exp.mu.Unlock()
	if len(exp.ctxs) != 1 || exp.ctxs[0].Err() != nil {
		t.Fatalf("export context: %d contexts, err %v", len(exp.ctxs), exp.ctxs[0].Err())
	}
}

type oneProvider struct{}

func (oneProvider) Endpoint(host string) (evaluator.Endpoint, bool) {
	return evaluator.Endpoint{Provider: "anthropic"}, host == "api.anthropic.com"
}
func (oneProvider) PathModel(string, string) (string, bool)          { return "", false }
func (oneProvider) ModelSpellings(_, _, m string) ([]string, string) { return []string{m}, "" }

// An encoded body's model cannot be read, even when the bytes look like JSON.
func TestEncodedBodyModelUnreadable(t *testing.T) {
	tests := []struct {
		encoding   string
		unreadable bool
		model      string
	}{
		{"gzip", true, ""},
		{"identity", false, "claude-opus-5-5"},
		{"", false, "claude-opus-5-5"},
	}
	for _, tt := range tests {
		st, h := start(t, Config{Evaluator: evaluator.New(oneProvider{})})
		kv := []string{"x-request-id", "rid-e"}
		if tt.encoding != "" {
			kv = append(kv, "content-encoding", tt.encoding)
		}
		sendHeaders(t, st, kv...)
		sendBody(t, st, reqBody, true)
		recv(t, st)
		must(t, st.CloseSend())
		r := h.waitRecords(t, 1)[0]
		if r.ModelUnreadable != tt.unreadable || r.Model != tt.model || r.Provider != "anthropic" {
			t.Errorf("encoding %q: model %q unreadable %v", tt.encoding, r.Model, r.ModelUnreadable)
		}
		if got := r.C7().Gateway["model_unreadable"] == true; got != tt.unreadable {
			t.Errorf("encoding %q: C7 model_unreadable %v", tt.encoding, got)
		}
	}
}

// A policy swapped mid-transaction applies to the next transaction only.
func TestCapturePolicySwapKeepsInFlightTransactions(t *testing.T) {
	exp := &fakeExporter{}
	policy := live(capture.NewPolicy(capture.Config{DefaultLevel: capture.LevelFull}, nil))
	st, h := start(t, Config{Evaluator: allowAll(), Capture: policy, Exporter: exp})
	sendHeaders(t, st, ":scheme", "https", "x-request-id", "rid-old")
	policy.Store(capture.NewPolicy(capture.Config{}, nil))
	sendBody(t, st, reqBody, true)
	recv(t, st)
	must(t, st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseHeaders{
		ResponseHeaders: &extprocv3.HttpHeaders{Headers: hdrs(":status", "200")}}}))
	recv(t, st)
	must(t, st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseBody{
		ResponseBody: &extprocv3.HttpBody{Body: []byte("answer"), EndOfStream: true}}}))
	recv(t, st)
	must(t, st.CloseSend())
	h.waitRecords(t, 1)
	txs := exp.all()
	if len(txs) != 1 || txs[0].Level != capture.LevelFull {
		t.Fatalf("in-flight transaction: %d exported %+v", len(txs), txs)
	}
	var body string
	for _, f := range txs[0].Fragments {
		if f.Part == capture.Body {
			body += string(f.Data)
		}
	}
	if body != reqBody+"answer" {
		t.Fatalf("in-flight transaction lost its bodies after the swap: %q", body)
	}

	// The next transaction uses the new policy and records nothing.
	st2, err := h.client.Process(context.Background())
	must(t, err)
	sendHeaders(t, st2, ":scheme", "https", "x-request-id", "rid-new")
	sendBody(t, st2, reqBody, true)
	recv(t, st2)
	must(t, st2.CloseSend())
	h.waitRecords(t, 2)
	if n := len(exp.all()); n != 1 {
		t.Fatalf("%d transactions exported after the swap to none", n)
	}
}
