package app

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	collogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"

	"github.com/kubescape/sandbox-gateway/internal/conntable"
	"github.com/kubescape/sandbox-gateway/internal/extproc"
	"github.com/kubescape/sandbox-gateway/pkg/plugin"
	"github.com/kubescape/sandbox-gateway/pkg/providers"
)

type emptyTable struct{}

func (emptyTable) Conn(conntable.Key) (conntable.Conn, bool, error) {
	return conntable.Conn{}, false, nil
}
func (emptyTable) Binding(uint64) (conntable.Binding, bool, error) {
	return conntable.Binding{}, false, nil
}

func TestRunNeedsATable(t *testing.T) {
	if err := Run(context.Background(), Config{Listen: "127.0.0.1:0"}); err == nil {
		t.Fatal("Run started without a connection table")
	}
}

// Run serves the shared server: an unknown connection is rejected, and the
// server stops when the context ends.
func TestRunServesAndStops(t *testing.T) {
	dir, err := os.MkdirTemp("", "app")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "p.sock")
	records := filepath.Join(dir, "records.jsonl")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{Listen: "unix://" + sock, Conns: emptyTable{}, RecordsFile: records})
	}()

	var conn *grpc.ClientConn
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("socket never appeared")
		}
		time.Sleep(10 * time.Millisecond)
	}
	conn, err = grpc.NewClient("passthrough:///p", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	st, err := extprocv3.NewExternalProcessorClient(conn).Process(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	attrs, _ := structpb.NewStruct(map[string]any{"source.address": "10.0.0.5:4242"})
	if err := st.Send(&extprocv3.ProcessingRequest{
		Attributes: map[string]*structpb.Struct{"envoy.filters.http.ext_proc": attrs},
		Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{
			Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{{Key: ":path", RawValue: []byte("/v1/messages")}}}}},
	}); err != nil {
		t.Fatal(err)
	}
	r, err := st.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if r.GetImmediateResponse().GetDetails() != "no_connection_entry" {
		t.Fatalf("response = %v", r)
	}
	_ = st.CloseSend()

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
	b, err := os.ReadFile(records)
	if err != nil || len(b) == 0 {
		t.Fatalf("no record written: %v", err)
	}
}

func TestRecordAttrsIdentity(t *testing.T) {
	a := (extproc.Record{Ended: "eos", Identity: &extproc.Identity{
		Namespace: "agents", Pod: "p", Container: "c", ControllerKind: "Deployment", ControllerName: "d",
		Posture: "deny", ConnLocalAddr: "10.0.0.5", ConnLocalPort: 4242, OrigDst: "1.2.3.4:443",
	}}).C7().Attrs()
	for k, want := range map[string]any{"namespace": "agents", "pod": "p", "container": "c", "controller_kind": "Deployment",
		"controller_name": "d", "fail_posture": "deny", "conn_local_addr": "10.0.0.5", "conn_local_port": 4242, "orig_dst": "1.2.3.4:443"} {
		if a[k] != want {
			t.Errorf("%s = %v, want %v", k, a[k], want)
		}
	}
}

type noopEval struct{}

func (noopEval) Classify(string, string, io.Reader) (string, string, bool) { return "", "", false }
func (noopEval) Evaluate(context.Context, plugin.Request) plugin.Verdict   { return plugin.Verdict{} }
func (noopEval) DenyResponse(string, plugin.Verdict) (int, http.Header, []byte) {
	return 403, nil, nil
}
func (noopEval) StreamError(string, string) []byte { return nil }

func TestEvaluatorUnavailableReported(t *testing.T) {
	srv := extproc.New(extproc.Config{Conns: emptyTable{}})
	if got := stats(srv, nil)["evaluator"]; got != "unavailable" {
		t.Fatalf("no evaluator: %v", got)
	}
	if got := stats(srv, noopEval{})["evaluator"]; got != "available" {
		t.Fatalf("with an evaluator: %v", got)
	}
	if _, ok := stats(srv, nil)["stuckEvaluatorCalls"]; !ok {
		t.Fatal("stats do not report stuck evaluator calls")
	}
}

// fakePolicies is a policy source whose sync the test controls, holding no
// objects.
type fakePolicies struct{ synced atomic.Bool }

func (f *fakePolicies) Resolve([]plugin.PolicyRef) ([]plugin.PolicySection, int, int) {
	return nil, 0, 0
}
func (f *fakePolicies) LostSince() time.Time    { return time.Time{} }
func (f *fakePolicies) Synced() bool            { return f.synced.Load() }
func (f *fakePolicies) Run(ctx context.Context) { <-ctx.Done() }

// boundTable says every connection is from one bound allow pod.
type boundTable struct{}

func (boundTable) Conn(conntable.Key) (conntable.Conn, bool, error) {
	return conntable.Conn{CgroupID: 7, BindingID: 1, OrigDst: netip.MustParseAddrPort("192.0.2.1:443")}, true, nil
}
func (boundTable) Binding(uint64) (conntable.Binding, bool, error) {
	return conntable.Binding{BindingID: 1, Posture: conntable.PostureAllow}, true, nil
}

// healthGet asks the health socket and returns the status and body.
func healthGet(t *testing.T, sock string) (int, map[string]any) {
	t.Helper()
	c := http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	}}}
	deadline := time.Now().Add(3 * time.Second)
	for {
		resp, err := c.Get("http://processor/healthz/processor")
		if err == nil {
			defer func() { _ = resp.Body.Close() }()
			var body map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&body)
			return resp.StatusCode, body
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func runWithHealth(t *testing.T, p PolicySource, conns conntable.Table, opts ...func(*Config)) (grpcSock, healthSock string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "app")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	grpcSock, healthSock = filepath.Join(dir, "p.sock"), filepath.Join(dir, "h.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	cfg := Config{Listen: "unix://" + grpcSock, HealthSocket: "unix://" + healthSock, Conns: conns, Policies: p, DebugAddr: ""}
	for _, o := range opts {
		o(&cfg)
	}
	go func() { done <- Run(ctx, cfg) }()
	t.Cleanup(func() { cancel(); <-done })
	return grpcSock, healthSock
}

func TestHealthFailsUntilFirstSync(t *testing.T) {
	p := &fakePolicies{}
	_, hs := runWithHealth(t, p, emptyTable{})
	if code, _ := healthGet(t, hs); code != http.StatusServiceUnavailable {
		t.Fatalf("before the sync: %d", code)
	}
	p.synced.Store(true)
	code, body := healthGet(t, hs)
	if code != http.StatusOK || body["evaluator"] != "unavailable" {
		t.Fatalf("after the sync: %d %v", code, body)
	}
	if _, ok := body["degradedDecisions"]; !ok {
		t.Fatalf("no degradedDecisions in %v", body)
	}
}

// A request from an allow pod with nothing cached is degraded, and the health
// body counts it.
func TestDegradedCounterInHealthBody(t *testing.T) {
	p := &fakePolicies{}
	p.synced.Store(true)
	gs, hs := runWithHealth(t, p, boundTable{})
	healthGet(t, hs) // up
	st := openStream(t, gs)
	if _, err := sendHeaders(st); err != nil {
		t.Fatal(err)
	}
	_ = st.CloseSend()
	deadline := time.Now().Add(3 * time.Second)
	for {
		_, body := healthGet(t, hs)
		if body["degradedDecisions"] == float64(1) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("health body = %v", body)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A shed request leaves the health path at 200. A pod at its own limit is
// counted; only a node-limit shed makes the body say overloaded.
func TestShedKeepsHealthUp(t *testing.T) {
	for _, tt := range []struct {
		name       string
		limit      func(*Config)
		counter    string
		overloaded bool
	}{
		{"pod limit", func(c *Config) { c.MaxPodRequests = 1 }, "podLimitSheds", false},
		{"node limit", func(c *Config) { c.MaxNodeRequests = 1 }, "nodeLimitSheds", true},
	} {
		t.Run(tt.name, func(t *testing.T) { shedKeepsHealthUp(t, tt.limit, tt.counter, tt.overloaded) })
	}
}

func shedKeepsHealthUp(t *testing.T, limit func(*Config), counter string, overloaded bool) {
	p := &fakePolicies{}
	p.synced.Store(true)
	gs, hs := runWithHealth(t, p, boundTable{}, limit, func(c *Config) { c.Providers = providers.Registry{} })
	if _, body := healthGet(t, hs); body["overloaded"] != false || body[counter] != float64(0) {
		t.Fatalf("before: %v", body)
	}
	held := openStream(t, gs)
	if r, err := sendHeaders(held); err != nil || r.GetImmediateResponse() != nil {
		t.Fatalf("first request: %v %v", r, err)
	}
	r, err := sendHeaders(openStream(t, gs))
	if err != nil || r.GetImmediateResponse().GetStatus().GetCode() != 529 {
		t.Fatalf("second request: %v %v", r, err)
	}
	code, body := healthGet(t, hs)
	if code != http.StatusOK || body["overloaded"] != overloaded || body[counter] != float64(1) {
		t.Fatalf("after: %d %v", code, body)
	}
}

func openStream(t *testing.T, sock string) extprocv3.ExternalProcessor_ProcessClient {
	t.Helper()
	conn, err := grpc.NewClient("passthrough:///p", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	st, err := extprocv3.NewExternalProcessorClient(conn).Process(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// sendHeaders sends one request's headers, with no body, and returns the answer.
func sendHeaders(st extprocv3.ExternalProcessor_ProcessClient) (*extprocv3.ProcessingResponse, error) {
	attrs, _ := structpb.NewStruct(map[string]any{"source.address": "10.0.0.5:4242"})
	if err := st.Send(&extprocv3.ProcessingRequest{
		Attributes: map[string]*structpb.Struct{"envoy.filters.http.ext_proc": attrs},
		Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{
			Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
				{Key: ":path", RawValue: []byte("/v1/messages")}, {Key: ":authority", RawValue: []byte("api.anthropic.com")}}}, EndOfStream: true}},
	}); err != nil {
		return nil, err
	}
	return st.Recv()
}

// The health body says which bodies the evaluator needs; the node controller streams per route only on "per-route".
func TestHealthDeclaresTheBodiesTheEvaluatorNeeds(t *testing.T) {
	for _, c := range []struct {
		perRoute bool
		want     string
	}{{true, "per-route"}, {false, "all"}} { // false is the negative control: the safe default
		p := &fakePolicies{}
		p.synced.Store(true)
		_, hs := runWithHealth(t, p, emptyTable{}, func(cfg *Config) { cfg.PerRouteBodies = c.perRoute })
		if _, body := healthGet(t, hs); body["bodies"] != c.want {
			t.Errorf("PerRouteBodies %v: bodies %v, want %s", c.perRoute, body["bodies"], c.want)
		}
	}
}

// A chunk budget that lets a header answer outlast Envoy's message_timeout stops the start.
func TestRunRefusesABudgetOverTheMessageTimeout(t *testing.T) {
	err := Run(context.Background(), Config{Listen: "127.0.0.1:0", Conns: emptyTable{}, ChunkBudget: 6 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "message_timeout") {
		t.Fatalf("err = %v", err)
	}
	// Negative control: the default budget fits.
	if b := extproc.HeaderAnswerBudget(0); b > extproc.MessageTimeout {
		t.Fatalf("the default budget %v is over %v", b, extproc.MessageTimeout)
	}
}

// A build's RecordSender gets the R-L7-GW records in place of -otlp-endpoint;
// without one the endpoint gets them (the control).
func TestRecordSenderReplacesTheEndpoint(t *testing.T) {
	for _, withSender := range []bool{true, false} {
		t.Run(map[bool]string{true: "sender", false: "endpoint"}[withSender], func(t *testing.T) {
			posted := make(chan *collogs.ExportLogsServiceRequest, 8)
			srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				req := &collogs.ExportLogsServiceRequest{}
				_ = proto.Unmarshal(b, req)
				posted <- req
			}))
			t.Cleanup(srv.Close)
			sent := make(chan *collogs.ExportLogsServiceRequest, 8)
			p := &fakePolicies{}
			p.synced.Store(true)
			sock, hs := runWithHealth(t, p, emptyTable{}, func(c *Config) {
				c.OTLPEndpoint = srv.URL
				if withSender {
					c.RecordSender = func(_ context.Context, req *collogs.ExportLogsServiceRequest) error {
						sent <- req
						return nil
					}
				}
			})
			healthGet(t, hs) // up
			if _, err := sendHeaders(openStream(t, sock)); err != nil {
				t.Fatal(err)
			}
			want, other := sent, posted
			if !withSender {
				want, other = posted, sent
			}
			select {
			case req := <-want:
				rec := req.GetResourceLogs()[0].GetScopeLogs()[0].GetLogRecords()[0]
				if rec.GetEventName() != "R-L7-GW" {
					t.Fatalf("event name %q", rec.GetEventName())
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no record exported")
			}
			select {
			case <-other:
				t.Fatal("the record also went the other way")
			case <-time.After(1500 * time.Millisecond):
			}
		})
	}
}

// An observed upgrade whose observer never comes still reaches the records file when Run stops, even with its stream open at the cancel.
func TestRunFlushesAWaitingUpgradeRecord(t *testing.T) {
	dir, err := os.MkdirTemp("", "app") // short: a unix socket path has a length limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock, records := filepath.Join(dir, "p.sock"), filepath.Join(dir, "records.jsonl")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, Config{Listen: "unix://" + sock, Conns: boundTable{}, RecordsFile: records}) }()
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("socket never appeared")
		}
	}
	conn, err := grpc.NewClient("passthrough:///p", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	sctx := metadata.AppendToOutgoingContext(context.Background(), extproc.ObservedHeader, "true")
	st, err := extprocv3.NewExternalProcessorClient(conn).Process(sctx)
	if err != nil {
		t.Fatal(err)
	}
	hdrs := func(kv ...string) *corev3.HeaderMap {
		m := &corev3.HeaderMap{}
		for i := 0; i < len(kv); i += 2 {
			m.Headers = append(m.Headers, &corev3.HeaderValue{Key: kv[i], RawValue: []byte(kv[i+1])})
		}
		return m
	}
	attrs, _ := structpb.NewStruct(map[string]any{"source.address": "10.0.0.5:4242"})
	if err := st.Send(&extprocv3.ProcessingRequest{
		Attributes: map[string]*structpb.Struct{"envoy.filters.http.ext_proc": attrs},
		Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{Headers: hdrs(
			":method", "GET", ":path", "/ws", ":authority", "echo.example.com", "upgrade", "websocket", "connection", "upgrade", "x-request-id", "ws-run")}},
	}); err != nil {
		t.Fatal(err)
	}
	if r, err := st.Recv(); err != nil || r.GetImmediateResponse() != nil {
		t.Fatalf("upgrade refused: %v %v", r, err)
	}
	if err := st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseHeaders{
		ResponseHeaders: &extprocv3.HttpHeaders{Headers: hdrs(":status", "101")}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Recv(); err != nil {
		t.Fatal(err)
	}
	// Cancel with the stream still open, so the record reaches the join only during the graceful stop.
	cancel()
	time.Sleep(200 * time.Millisecond)
	_ = st.CloseSend()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v", err)
		}
	case <-time.After(4 * time.Second): // under the 5 s join wait, so only the shutdown flush can write it
		t.Fatal("Run did not stop")
	}
	b, err := os.ReadFile(records)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var r struct {
			TransactionID string `json:"transaction_id"`
		}
		if json.Unmarshal([]byte(line), &r) == nil && r.TransactionID != "" {
			got = append(got, r.TransactionID)
		}
	}
	if len(got) != 1 || got[0] != "ws-run" {
		t.Fatalf("records %q", got)
	}
}
