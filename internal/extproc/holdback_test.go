package extproc

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
)

// streamThrough sends a request, response headers of contentType and chunks;
// with stallAfter > 0 the chunk after that many stalls. It returns the bytes
// forwarded for each answered chunk, and the final frame when one ends the stream.
func streamThrough(t *testing.T, contentType string, chunks [][]byte, stallAfter int, extraHeaders ...string) (bodies [][]byte, last *extprocv3.StreamedBodyResponse) {
	t.Helper()
	budget := DefaultChunkBudget // only stall tests need the watchdog to fire fast
	if stallAfter > 0 {
		budget = testBudget
	}
	_, h := start(t, Config{Evaluator: allowAll(), ChunkBudget: budget, Faults: Faults{StallAfterChunks: stallAfter}})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	st, err := h.client.Process(ctx)
	must(t, err)
	sendHeaders(t, st)
	sendBody(t, st, reqBody, true)
	recv(t, st)
	must(t, st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseHeaders{
		ResponseHeaders: &extprocv3.HttpHeaders{Headers: hdrs(append([]string{":status", "200", "content-type", contentType}, extraHeaders...)...)}}}))
	recv(t, st)
	for i, c := range chunks {
		must(t, st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseBody{
			ResponseBody: &extprocv3.HttpBody{Body: c, EndOfStream: stallAfter == 0 && i == len(chunks)-1}}}))
	}
	answered := len(chunks)
	if stallAfter > 0 {
		answered = stallAfter
	}
	for range answered {
		bodies = append(bodies, recv(t, st).GetResponseBody().GetResponse().GetBodyMutation().GetStreamedResponse().GetBody())
	}
	if stallAfter > 0 {
		last = recv(t, st).GetResponseBody().GetResponse().GetBodyMutation().GetStreamedResponse()
	}
	return bodies, last
}

func strs(ss ...string) [][]byte {
	out := make([][]byte, len(ss))
	for i, s := range ss {
		out[i] = []byte(s)
	}
	return out
}

// A stall after a chunk that ends inside an SSE event: the partial event is
// never forwarded, so the error frame follows whole events only.
func TestSSEFrameNotInsideAnEvent(t *testing.T) {
	bodies, last := streamThrough(t, "text/event-stream", strs(respSSE[0], respSSE[1], respSSE[2]), 2)
	partial := "event: content_"
	if got := string(bodies[1]); got != strings.TrimSuffix(respSSE[1], partial) {
		t.Fatalf("second chunk forwarded %q", got)
	}
	if !last.GetEndOfStream() || string(last.GetBody()) != fakeStreamError("anthropic", "watchdog") {
		t.Fatalf("frame eos=%v %q", last.GetEndOfStream(), last.GetBody())
	}
}

// Held bytes are released once the event completes, and everything reaches the client.
func TestSSEHoldBackForwardsEverything(t *testing.T) {
	in := strs(respSSE...)
	bodies, _ := streamThrough(t, "text/event-stream", in, 0)
	if got, want := string(bytes.Join(bodies, nil)), strings.Join(respSSE, ""); got != want {
		t.Fatalf("forwarded\n%q\nwant\n%q", got, want)
	}
	if string(bodies[2]) != "event: content_"+respSSE[2] {
		t.Fatalf("third chunk %q", bodies[2])
	}
}

// A JSON body is not held back: it is not a stream of events.
func TestJSONNotHeldBack(t *testing.T) {
	bodies, _ := streamThrough(t, "application/json", strs(`{"id":"a",`, `"x":1}`), 0)
	if string(bodies[0]) != `{"id":"a",` {
		t.Fatalf("first chunk %q", bodies[0])
	}
}

func esFrame(t *testing.T, payload string) []byte {
	t.Helper()
	var b bytes.Buffer
	must(t, eventstream.NewEncoder().Encode(&b, eventstream.Message{Headers: eventstream.Headers{
		{Name: ":message-type", Value: eventstream.StringValue("event")},
		{Name: ":event-type", Value: eventstream.StringValue("chunk")},
	}, Payload: []byte(payload)}))
	return b.Bytes()
}

// The same for an AWS event stream: a half frame is held, so the exception frame follows whole frames.
func TestEventStreamFrameNotInsideAMessage(t *testing.T) {
	f1, f2 := esFrame(t, `{"bytes":"e30="}`), esFrame(t, `{"bytes":"e30="}`)
	half := len(f2) / 2
	chunk1 := append(append([]byte(nil), f1...), f2[:half]...)
	bodies, last := streamThrough(t, "application/vnd.amazon.eventstream", [][]byte{chunk1, f2[half:], f1}, 1)
	if !bytes.Equal(bodies[0], f1) {
		t.Fatalf("forwarded %d bytes, want the first whole frame (%d)", len(bodies[0]), len(f1))
	}
	if !last.GetEndOfStream() || len(last.GetBody()) == 0 {
		t.Fatalf("frame eos=%v %q", last.GetEndOfStream(), last.GetBody())
	}
}

// A body that ends in trailers: the held tail is forwarded before the trailers.
func TestSSEHeldTailFlushedAtTrailers(t *testing.T) {
	_, h := start(t, Config{Evaluator: allowAll()})
	st, err := h.client.Process(context.Background())
	must(t, err)
	sendHeaders(t, st)
	sendBody(t, st, reqBody, true)
	recv(t, st)
	must(t, st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseHeaders{
		ResponseHeaders: &extprocv3.HttpHeaders{Headers: hdrs(":status", "200", "content-type", "text/event-stream")}}}))
	recv(t, st)
	tail := "event: message_stop\rdata: {\"type\":\"message_stop\"}\r"
	must(t, st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseBody{
		ResponseBody: &extprocv3.HttpBody{Body: []byte(respSSE[0] + tail)}}}))
	if got := string(recv(t, st).GetResponseBody().GetResponse().GetBodyMutation().GetStreamedResponse().GetBody()); got != respSSE[0] {
		t.Fatalf("chunk forwarded %q", got)
	}
	must(t, st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseTrailers{
		ResponseTrailers: &extprocv3.HttpTrailers{}}}))
	if got := string(recv(t, st).GetResponseBody().GetResponse().GetBodyMutation().GetStreamedResponse().GetBody()); got != tail {
		t.Fatalf("tail forwarded %q", got)
	}
	if recv(t, st).GetResponseTrailers() == nil {
		t.Fatal("no trailers answer")
	}
}

// A compressed stream has no event boundaries the processor can see: nothing
// is held and no uncompressed frame is appended.
func TestCompressedStreamNotHeldNoFrame(t *testing.T) {
	bodies, last := streamThrough(t, "text/event-stream", strs(respSSE[0], respSSE[1], respSSE[2]), 2, "content-encoding", "gzip")
	if string(bodies[1]) != respSSE[1] {
		t.Fatalf("second chunk forwarded %q", bodies[1])
	}
	if !last.GetEndOfStream() || len(last.GetBody()) != 0 {
		t.Fatalf("frame on a compressed stream: %q", last.GetBody())
	}
}

// The content type is matched however it is cased or padded.
func TestEventStreamContentTypeNormalized(t *testing.T) {
	f1, f2 := esFrame(t, `{"bytes":"e30="}`), esFrame(t, `{"bytes":"e30="}`)
	chunk1 := append(append([]byte(nil), f1...), f2[:len(f2)/2]...)
	bodies, last := streamThrough(t, " Application/VND.Amazon.EventStream", [][]byte{chunk1, f1}, 1)
	if !bytes.Equal(bodies[0], f1) || len(last.GetBody()) == 0 {
		t.Fatalf("forwarded %d bytes (want %d), frame %d bytes", len(bodies[0]), len(f1), len(last.GetBody()))
	}
}

// After an event-stream decode error the bytes pass through untouched: no SSE
// hold-back, and no error frame onto a stream that is not event-stream frames.
func TestEventStreamDecodeErrorPassesThrough(t *testing.T) {
	f1 := esFrame(t, `{"bytes":"e30="}`)
	junk := []byte("data: not a frame, and no blank line")
	bodies, last := streamThrough(t, "application/vnd.amazon.eventstream", [][]byte{f1, junk, junk, f1}, 3)
	if !bytes.Equal(bodies[0], f1) || !bytes.Equal(bodies[1], junk) || !bytes.Equal(bodies[2], junk) {
		t.Fatalf("forwarded %q %q %q", bodies[0], bodies[1], bodies[2])
	}
	if len(last.GetBody()) != 0 {
		t.Fatalf("frame after a decode error: %q", last.GetBody())
	}
}

// An event-stream frame larger than maxHeldEvent is forwarded as it comes once
// the cap is hit, not held again a megabyte at a time.
func TestOversizedFrameForwardedAsItComes(t *testing.T) {
	big := esFrame(t, `{"bytes":"`+strings.Repeat("A", maxHeldEvent*3/2)+`"}`)
	part := maxHeldEvent * 3 / 5
	chunks := [][]byte{big[:part], big[part : 2*part], big[2*part : 2*part+1000], big[2*part+1000:]}
	bodies, _ := streamThrough(t, "application/vnd.amazon.eventstream", chunks, 0)
	if len(bodies[0]) != 0 || len(bodies[1]) != 2*part || len(bodies[2]) != 1000 {
		t.Fatalf("forwarded %d, %d, %d bytes", len(bodies[0]), len(bodies[1]), len(bodies[2]))
	}
	if !bytes.Equal(bytes.Join(bodies, nil), big) {
		t.Fatal("the frame did not arrive whole")
	}
}
