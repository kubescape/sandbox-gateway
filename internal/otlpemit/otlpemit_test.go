package otlpemit

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	collogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"

	"github.com/kubescape/sandbox-gateway/internal/record"
)

// The backend's ingester keys records on the "account" resource attribute
// (SUB-9954), so the export must carry it, with the node and the family.
func TestExportCarriesTenantAndFamily(t *testing.T) {
	got := make(chan *collogs.ExportLogsServiceRequest, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		req := &collogs.ExportLogsServiceRequest{}
		if err := proto.Unmarshal(b, req); err != nil {
			t.Error(err)
		}
		got <- req
	}))
	defer srv.Close()

	e := New(srv.URL, "node-a", "acct-1").WithCluster("cluster-1")
	e.Add(time.Now(), map[string]any{"verdict": "allow"})
	if err := e.Flush(); err != nil {
		t.Fatal(err)
	}
	rl := (<-got).GetResourceLogs()[0]
	res := map[string]string{}
	for _, kv := range rl.GetResource().GetAttributes() {
		res[kv.GetKey()] = kv.GetValue().GetStringValue()
	}
	if res["account"] != "acct-1" || res["k8s.node.name"] != "node-a" || res["service.name"] != "sandbox-egress-gateway" ||
		res["k8s.cluster.name"] != "cluster-1" {
		t.Fatalf("resource attributes: %v", res)
	}
	sl := rl.GetScopeLogs()[0]
	if sl.GetScope().GetName() != EventFamily || sl.GetLogRecords()[0].GetEventName() != EventFamily {
		t.Fatalf("scope %q, event %q", sl.GetScope().GetName(), sl.GetLogRecords()[0].GetEventName())
	}
}

// A build's sender gets the batch, and a failed send counts the records as failed.
func TestSenderGetsTheBatch(t *testing.T) {
	var got *collogs.ExportLogsServiceRequest
	fail := false
	e := NewWithSender(func(ctx context.Context, req *collogs.ExportLogsServiceRequest) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("send without a deadline")
		}
		got = req
		if fail {
			return errors.New("refused")
		}
		return nil
	}, "node-a", "acct-1")
	e.Add(time.Now(), map[string]any{"verdict": "allow"})
	e.Add(time.Now(), map[string]any{"verdict": "deny"})
	if err := e.Flush(); err != nil {
		t.Fatal(err)
	}
	if n := len(got.GetResourceLogs()[0].GetScopeLogs()[0].GetLogRecords()); n != 2 || e.Sent != 2 {
		t.Fatalf("records %d, sent %d", n, e.Sent)
	}
	fail = true
	e.Add(time.Now(), map[string]any{"verdict": "allow"})
	if err := e.Flush(); err == nil || e.Failed != 1 {
		t.Fatalf("error %v, failed %d", err, e.Failed)
	}
}

// The HTTP sender reports a non-2xx answer.
func TestHTTPSenderReportsAStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	e := New(srv.URL, "node-a", "acct-1")
	e.Add(time.Now(), map[string]any{"verdict": "allow"})
	if err := e.Flush(); err == nil || e.Failed != 1 {
		t.Fatalf("error %v, failed %d", err, e.Failed)
	}
}

// A large batch is split so no request passes a gRPC collector's size limit.
func TestFlushSplitsALargeBatch(t *testing.T) {
	var sizes []int
	e := NewWithSender(func(_ context.Context, req *collogs.ExportLogsServiceRequest) error {
		sizes = append(sizes, len(req.GetResourceLogs()[0].GetScopeLogs()[0].GetLogRecords()))
		return nil
	}, "node-a", "acct-1")
	for range maxRecordsPerRequest + 1 {
		e.Add(time.Now(), map[string]any{"verdict": "allow"})
	}
	if err := e.Flush(); err != nil {
		t.Fatal(err)
	}
	if len(sizes) != 2 || sizes[0] != maxRecordsPerRequest || sizes[1] != 1 || e.Sent != maxRecordsPerRequest+1 {
		t.Fatalf("requests %v, sent %d", sizes, e.Sent)
	}
}

// Run sends the last batch when stopped.
func TestRunFlushesOnStop(t *testing.T) {
	got := make(chan int, 1)
	e := NewWithSender(func(_ context.Context, req *collogs.ExportLogsServiceRequest) error {
		got <- len(req.GetResourceLogs()[0].GetScopeLogs()[0].GetLogRecords())
		return nil
	}, "node-a", "acct-1")
	e.Add(time.Now(), map[string]any{"verdict": "allow"})
	stop := make(chan struct{})
	close(stop)
	e.Run(time.Hour, stop, nil)
	if n := <-got; n != 1 {
		t.Fatalf("records %d", n)
	}
}

// sizeLimitedSender rejects requests over maxRequestBytes, like a gRPC collector,
// and keeps the "verdict" of every record it accepts.
func sizeLimitedSender(sizes *[]int, verdicts *[]string) Sender {
	return func(_ context.Context, req *collogs.ExportLogsServiceRequest) error {
		n := proto.Size(req)
		*sizes = append(*sizes, n)
		if n > maxRequestBytes {
			return errors.New("request too large")
		}
		for _, r := range req.GetResourceLogs()[0].GetScopeLogs()[0].GetLogRecords() {
			for _, a := range r.GetAttributes() {
				if a.GetKey() == "verdict" {
					*verdicts = append(*verdicts, a.GetValue().GetStringValue())
				}
			}
		}
		return nil
	}
}

func longPathAttrs(pathLen int, verdict string) map[string]any {
	return record.Record{Verdict: verdict, Gateway: map[string]any{"path": "/" + strings.Repeat("a", pathLen-1)}}.Attrs()
}

// 1000 records with 4 KiB paths encode to more than 4 MiB, so Flush splits by
// size: every request fits, and the short record after them still arrives.
func TestFlushSplitsByEncodedSize(t *testing.T) {
	var sizes []int
	var verdicts []string
	e := NewWithSender(sizeLimitedSender(&sizes, &verdicts), "node-a", "acct-1")
	for range maxRecordsPerRequest {
		e.Add(time.Now(), longPathAttrs(4096, "allow"))
	}
	e.Add(time.Now(), map[string]any{"verdict": "last"})
	if err := e.Flush(); err != nil {
		t.Fatalf("flush: %v (request sizes %v)", err, sizes)
	}
	for _, n := range sizes {
		if n > maxRequestBytes {
			t.Fatalf("request of %d bytes, over %d (sizes %v)", n, maxRequestBytes, sizes)
		}
	}
	if len(sizes) < 2 || e.Sent != maxRecordsPerRequest+1 || e.Failed != 0 || verdicts[len(verdicts)-1] != "last" {
		t.Fatalf("requests %v, sent %d, failed %d", sizes, e.Sent, e.Failed)
	}
}

// A record too large for any request is dropped and counted alone; the
// records around it still ship.
func TestFlushDropsAnOversizedRecordAlone(t *testing.T) {
	var sizes []int
	var verdicts []string
	e := NewWithSender(sizeLimitedSender(&sizes, &verdicts), "node-a", "acct-1")
	e.Add(time.Now(), map[string]any{"verdict": "first"})
	e.Add(time.Now(), longPathAttrs(maxRequestBytes+1, "huge"))
	e.Add(time.Now(), map[string]any{"verdict": "last"})
	if err := e.Flush(); err == nil {
		t.Fatal("dropping a record must be reported")
	}
	for _, n := range sizes {
		if n > maxRequestBytes {
			t.Fatalf("oversized record was sent: %d bytes", n)
		}
	}
	if e.Sent != 2 || e.Failed != 1 || strings.Join(verdicts, ",") != "first,last" {
		t.Fatalf("sent %d, failed %d, verdicts %v", e.Sent, e.Failed, verdicts)
	}
}

// A failed request counts only its own records; later requests are still tried.
func TestFlushCountsOnlyTheFailedRequest(t *testing.T) {
	calls := 0
	e := NewWithSender(func(_ context.Context, req *collogs.ExportLogsServiceRequest) error {
		calls++
		if calls == 1 {
			return errors.New("refused")
		}
		return nil
	}, "node-a", "acct-1")
	for range maxRecordsPerRequest + 1 {
		e.Add(time.Now(), map[string]any{"verdict": "allow"})
	}
	if err := e.Flush(); err == nil {
		t.Fatal("want the failed request's error")
	}
	if calls != 2 || e.Failed != maxRecordsPerRequest || e.Sent != 1 {
		t.Fatalf("calls %d, failed %d, sent %d", calls, e.Failed, e.Sent)
	}
}

// One deadline bounds the whole flush: a sender that hangs until canceled
// costs one timeout, and the records it never got to count failed.
func TestFlushHasOneDeadline(t *testing.T) {
	calls := 0
	e := NewWithSender(func(ctx context.Context, _ *collogs.ExportLogsServiceRequest) error {
		calls++
		<-ctx.Done()
		return ctx.Err()
	}, "node-a", "acct-1")
	e.timeout = 200 * time.Millisecond
	for range 2*maxRecordsPerRequest + 1 {
		e.Add(time.Now(), map[string]any{"gateway.path": "/v1"})
	}
	start := time.Now()
	err := e.Flush()
	if took := time.Since(start); took > time.Second {
		t.Fatalf("flush took %v, want about one 200ms deadline", took)
	}
	if err == nil || calls != 1 {
		t.Fatalf("err=%v calls=%d, want an error and one attempted request", err, calls)
	}
	if e.Failed != 2*maxRecordsPerRequest+1 || e.Sent != 0 {
		t.Fatalf("sent=%d failed=%d, want 0 and %d", e.Sent, e.Failed, 2*maxRecordsPerRequest+1)
	}
}

// A fast failure does not stop the flush: later requests are still sent.
func TestFlushContinuesAfterFastFailure(t *testing.T) {
	calls := 0
	e := NewWithSender(func(context.Context, *collogs.ExportLogsServiceRequest) error {
		calls++
		if calls == 1 {
			return errors.New("refused")
		}
		return nil
	}, "node-a", "acct-1")
	for range maxRecordsPerRequest + 1 {
		e.Add(time.Now(), map[string]any{"gateway.path": "/v1"})
	}
	if err := e.Flush(); err == nil {
		t.Fatal("want the first request's error")
	}
	if calls != 2 || e.Sent != 1 || e.Failed != maxRecordsPerRequest {
		t.Fatalf("calls=%d sent=%d failed=%d, want 2, 1, %d", calls, e.Sent, e.Failed, maxRecordsPerRequest)
	}
}

func TestNoClusterNoAttribute(t *testing.T) {
	for _, kv := range New("http://unused", "node-a", "acct-1").WithCluster("").resource {
		if kv.GetKey() == "k8s.cluster.name" {
			t.Fatal("an empty cluster name was sent")
		}
	}
}
