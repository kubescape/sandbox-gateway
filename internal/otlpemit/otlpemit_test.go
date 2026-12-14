package otlpemit

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	collogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"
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

	e := New(srv.URL, "node-a", "acct-1")
	e.Add(time.Now(), map[string]any{"verdict": "allow"})
	if err := e.Flush(); err != nil {
		t.Fatal(err)
	}
	rl := (<-got).GetResourceLogs()[0]
	res := map[string]string{}
	for _, kv := range rl.GetResource().GetAttributes() {
		res[kv.GetKey()] = kv.GetValue().GetStringValue()
	}
	if res["account"] != "acct-1" || res["k8s.node.name"] != "node-a" || res["service.name"] != "sandbox-egress-gateway" {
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
