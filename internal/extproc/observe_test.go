package extproc

import (
	"context"
	"strconv"
	"sync"
	"testing"
	"time"

	extprocfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc/metadata"
)

// wsText is an unmasked WebSocket text frame.
func wsText(s string) string { return "\x81" + string(rune(len(s))) + s }

const wsClose = "\x88\x02\x03\xe8" // close, 1000

// mainStream opens a main ext_proc stream, marked observed as Envoy marks an observer route's.
func mainStream(t *testing.T, h *harness, observedRoute bool) extprocv3.ExternalProcessor_ProcessClient {
	t.Helper()
	ctx := context.Background()
	if observedRoute {
		ctx = metadata.AppendToOutgoingContext(ctx, ObservedHeader, "true")
	}
	st, err := h.client.Process(ctx)
	must(t, err)
	return st
}

// upgradeHeaders sends an upgrade's request headers as Envoy does on a headers-only route.
func upgradeHeaders(t *testing.T, st extprocv3.ExternalProcessor_ProcessClient, id string) *extprocv3.ProcessingResponse {
	t.Helper()
	must(t, st.Send(&extprocv3.ProcessingRequest{
		Attributes:     srcAttrs(testSource),
		ProtocolConfig: &extprocv3.ProtocolConfiguration{RequestBodyMode: extprocfilterv3.ProcessingMode_NONE, ResponseBodyMode: extprocfilterv3.ProcessingMode_NONE},
		Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{
			Headers: hdrs(":method", "GET", ":path", "/ws", ":authority", "echo.example.com", "upgrade", "websocket", "connection", "upgrade", "x-request-id", id)}}}))
	return recv(t, st)
}

func upgradeResponse(t *testing.T, st extprocv3.ExternalProcessor_ProcessClient) {
	t.Helper()
	must(t, st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseHeaders{
		ResponseHeaders: &extprocv3.HttpHeaders{Headers: hdrs(":status", "101")}}}))
	recv(t, st)
}

// observer streams what Envoy's observer sends for one upgrade: headers, two frames each way and the server's close.
func observer(t *testing.T, h *harness, id string) {
	t.Helper()
	st, err := h.client.Process(context.Background())
	must(t, err)
	send := func(r *extprocv3.ProcessingRequest) {
		r.ObservabilityMode = true
		must(t, st.Send(r))
	}
	send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{
		Headers: hdrs(":method", "GET", ":path", "/ws", "upgrade", "websocket", "x-request-id", id)}}})
	for _, m := range []string{"one", "two"} {
		send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{RequestBody: &extprocv3.HttpBody{Body: []byte(wsText(m))}}})
		send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseBody{ResponseBody: &extprocv3.HttpBody{Body: []byte(wsText("echo:" + m))}}})
	}
	send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseBody{ResponseBody: &extprocv3.HttpBody{Body: []byte(wsClose)}}})
	must(t, st.CloseSend())
	// The processor never answers an observer: the stream just ends.
	if r, err := st.Recv(); err == nil {
		t.Fatalf("observer got an answer: %v", r)
	}
}

func wantJoined(t *testing.T, r Record) {
	t.Helper()
	ws := r.WebSocket
	if ws == nil || ws.MessagesIn != 2 || ws.MessagesOut != 2 || ws.BytesIn != 6 || ws.BytesOut != 16 {
		t.Fatalf("websocket counts %+v", ws)
	}
	if r.RequestBytes != 10 || r.ResponseChunks != 3 || r.ResponseBytes != 24 || !r.ObservabilityMode || r.HeadersOnly ||
		r.Ended != "stream_closed" || r.Status != "101" || r.Identity == nil || r.Verdict == nil {
		t.Fatalf("record %+v", r)
	}
}

// An observed upgrade's record joins the main stream's decision with the observer's frame counts, whichever ends first.
func TestObserverCountsJoinTheMainRecord(t *testing.T) {
	for _, observerFirst := range []bool{false, true} {
		_, h := start(t, Config{Evaluator: allowAll()})
		st := mainStream(t, h, true)
		if r := upgradeHeaders(t, st, "ws-1"); r.GetRequestHeaders() == nil {
			t.Fatalf("upgrade: %v", r)
		}
		upgradeResponse(t, st)
		if observerFirst {
			observer(t, h, "ws-1")
			time.Sleep(50 * time.Millisecond)
			if n := len(h.snapshot()); n != 0 {
				t.Fatalf("%d records before the main stream ended", n)
			}
		}
		must(t, st.CloseSend())
		if !observerFirst {
			time.Sleep(50 * time.Millisecond)
			if n := len(h.snapshot()); n != 0 {
				t.Fatalf("%d records before the observer ended", n)
			}
			observer(t, h, "ws-1")
		}
		recs := h.waitRecords(t, 1)
		wantJoined(t, recs[0])
		time.Sleep(50 * time.Millisecond)
		if n := len(h.snapshot()); n != 1 {
			t.Fatalf("%d records, want one", n)
		}
		if got := h.srv.Total.Load(); got != 1 {
			t.Fatalf("total %d: the observer counted as a transaction", got)
		}
	}
}

// An observer stream decides nothing: it needs no identity and gets no answer, so the main stream alone refuses.
func TestObserverMakesNoDecision(t *testing.T) {
	_, h := startRaw(t, Config{Evaluator: enforceDeny()}) // no connection table: every main stream is refused
	observer(t, h, "nobody")
	st := mainStream(t, h, true)
	if r := upgradeHeaders(t, st, "ws-2"); r.GetImmediateResponse() == nil {
		t.Fatalf("want the main stream to refuse, got %v", r)
	}
	// A refused upgrade waits for no observer.
	if r := h.waitRecords(t, 1)[0]; r.Ended != "rejected" || r.WebSocket == nil || r.ObservabilityMode {
		t.Fatalf("record %+v", r)
	}
	if n := len(h.srv.joins.m); n != 0 {
		t.Fatalf("%d joins pending", n)
	}
}

// A main stream whose observer never comes still emits its record, without the counts.
func TestMainRecordWithoutItsObserver(t *testing.T) {
	_, h := start(t, Config{Evaluator: allowAll()})
	h.srv.joins.wait = 100 * time.Millisecond
	st := mainStream(t, h, true)
	upgradeHeaders(t, st, "ws-3")
	upgradeResponse(t, st)
	must(t, st.CloseSend())
	r := h.waitRecords(t, 1)[0]
	if r.ObservabilityMode || r.WebSocket == nil || r.WebSocket.MessagesIn != 0 || r.Ended != "headers_only" {
		t.Fatalf("record %+v", r)
	}
	// A late observer is dropped, not emitted alone.
	observer(t, h, "ws-3")
	time.Sleep(50 * time.Millisecond)
	if n := len(h.snapshot()); n != 1 {
		t.Fatalf("%d records", n)
	}
}

// Negative control: a route without the observer emits as the stream ends and expects no join.
func TestUnobservedUpgradeEmitsAtOnce(t *testing.T) {
	_, h := start(t, Config{Evaluator: allowAll()})
	h.srv.joins.wait = time.Hour
	st := mainStream(t, h, false)
	upgradeHeaders(t, st, "ws-4")
	upgradeResponse(t, st)
	must(t, st.CloseSend())
	if r := h.waitRecords(t, 1)[0]; r.ObservabilityMode || r.Ended != "headers_only" {
		t.Fatalf("record %+v", r)
	}
	if n := len(h.srv.joins.m); n != 0 {
		t.Fatalf("%d joins pending", n)
	}
}

func (h *harness) snapshot() []Record {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]Record(nil), h.records...)
}

// A record waiting for its observer goes out when the processor shuts down.
func TestFlushJoinsEmitsWaitingRecords(t *testing.T) {
	_, h := start(t, Config{Evaluator: allowAll()})
	h.srv.joins.wait = time.Hour
	st := mainStream(t, h, true)
	upgradeHeaders(t, st, "ws-5")
	upgradeResponse(t, st)
	must(t, st.CloseSend())
	deadline := time.Now().Add(3 * time.Second)
	for {
		h.srv.joins.mu.Lock()
		waiting := h.srv.joins.m["ws-5"] != nil && h.srv.joins.m["ws-5"].rec != nil
		h.srv.joins.mu.Unlock()
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the record never waited for its observer")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n := len(h.snapshot()); n != 0 {
		t.Fatalf("%d records before the flush", n)
	}
	h.srv.FlushJoins()
	if r := h.waitRecords(t, 1)[0]; r.TransactionID != "ws-5" || r.ObservabilityMode {
		t.Fatalf("record %+v", r)
	}
}

// Shutdown waits for a timer emit already off the map, so the outputs never close under it.
func TestFlushJoinsWaitsForTimerEmit(t *testing.T) {
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	j := newJoins(func(Record) { close(started); <-release; close(done) })
	j.wait = time.Millisecond
	j.expect("id")
	j.mainDone("id", Record{})
	<-started
	returned := make(chan struct{})
	go func() { (&Server{joins: j}).FlushJoins(); close(returned) }()
	select {
	case <-returned:
		t.Fatal("FlushJoins returned while a timer emit was still writing")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	<-done
	<-returned
}

// Every record goes out exactly once and none after FlushJoins returns, with timers firing during the flush.
func TestFlushJoinsRacesTimers(t *testing.T) {
	const n = 50
	var mu sync.Mutex
	closed := false
	seen := map[string]int{}
	j := newJoins(func(r Record) {
		time.Sleep(10 * time.Millisecond)
		mu.Lock()
		defer mu.Unlock()
		if closed {
			t.Errorf("record %s written after the outputs closed", r.TransactionID)
		}
		seen[r.TransactionID]++
	})
	j.wait = time.Millisecond
	for i := range n {
		id := strconv.Itoa(i)
		j.expect(id)
		j.mainDone(id, Record{TransactionID: id})
	}
	time.Sleep(5 * time.Millisecond)
	(&Server{joins: j}).FlushJoins()
	mu.Lock()
	closed = true
	got := len(seen)
	for id, c := range seen {
		if c != 1 {
			t.Errorf("record %s emitted %d times", id, c)
		}
	}
	mu.Unlock()
	if got != n {
		t.Fatalf("%d of %d records emitted", got, n)
	}
}

// After the flush, a late main stream emits at once rather than starting a timer.
func TestNoJoinAfterFlush(t *testing.T) {
	var got []Record
	j := newJoins(func(r Record) { got = append(got, r) })
	j.wait = time.Hour
	(&Server{joins: j}).FlushJoins()
	j.expect("late")
	j.mainDone("late", Record{TransactionID: "late"})
	if len(got) != 1 || len(j.m) != 0 {
		t.Fatalf("%d records, %d joins pending", len(got), len(j.m))
	}
}
