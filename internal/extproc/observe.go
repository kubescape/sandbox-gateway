package extproc

import (
	"sync"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc/metadata"
)

// ObservedHeader is the gRPC metadata Envoy sets on the main stream of an upgrade whose frames go to the observer (xds.ObservedHeader).
const ObservedHeader = "x-sandbox-observed"

// ObserverCloseTimeout is the observer filter's deferred_close_timeout: its stream ends this long after the HTTP stream.
const ObserverCloseTimeout = 2 * time.Second

// joinWait is how long a finished main stream waits for its observer before its record goes out without the frames.
const joinWait = ObserverCloseTimeout + 3*time.Second

// observedCounts is what an observer stream measured.
type observedCounts struct {
	requestBytes, responseChunks, responseBytes int
	ws                                          WSStats
}

// join is one upgrade's two streams: the main one's record and the observer's counts, each set when its stream ends.
type join struct {
	rec   *Record
	obs   *observedCounts
	timer *time.Timer
}

// joins holds each observed upgrade's record until both its streams end, keyed by transaction id.
type joins struct {
	mu       sync.Mutex
	m        map[string]*join
	wait     time.Duration
	emit     func(Record)
	closed   bool           // set by FlushJoins: no new joins, records go out at once
	inflight sync.WaitGroup // timer emits taken off the map but not yet written
}

func newJoins(emit func(Record)) *joins {
	return &joins{m: map[string]*join{}, wait: joinWait, emit: emit}
}

// observed reports whether Envoy marked this main stream's upgrade as observed.
func observed(stream extprocv3.ExternalProcessor_ProcessServer) bool {
	md, _ := metadata.FromIncomingContext(stream.Context())
	return len(md.Get(ObservedHeader)) > 0
}

// expect registers an upgrade the main stream let through, before Envoy can start its observer.
func (j *joins) expect(id string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.closed {
		j.m[id] = &join{}
	}
}

// mainDone takes the main stream's record; it goes out now if the observer is done, else when it is or after wait.
func (j *joins) mainDone(id string, rec Record) {
	j.mu.Lock()
	e := j.m[id]
	if e == nil || (j.closed && e.obs == nil) {
		delete(j.m, id)
		j.mu.Unlock()
		j.emit(rec)
		return
	}
	e.rec = &rec
	if e.obs == nil {
		e.timer = time.AfterFunc(j.wait, func() { j.flush(id, e) })
		j.mu.Unlock()
		return
	}
	delete(j.m, id)
	j.mu.Unlock()
	j.emit(merge(rec, e.obs))
}

// observerDone takes an observer's counts; ones for an upgrade not expected, or already flushed, are dropped.
func (j *joins) observerDone(id string, o *observedCounts) {
	j.mu.Lock()
	e := j.m[id]
	if e == nil {
		j.mu.Unlock()
		return
	}
	if e.rec == nil {
		e.obs = o
		j.mu.Unlock()
		return
	}
	delete(j.m, id)
	e.timer.Stop()
	j.mu.Unlock()
	j.emit(merge(*e.rec, o))
}

// flush sends a record whose observer never finished.
func (j *joins) flush(id string, e *join) {
	j.mu.Lock()
	if j.m[id] != e {
		j.mu.Unlock()
		return
	}
	delete(j.m, id)
	j.inflight.Add(1)
	j.mu.Unlock()
	defer j.inflight.Done()
	j.emit(*e.rec)
}

// FlushJoins emits every record still waiting for its observer, without the counts, and waits for timer emits in flight; call it once the gRPC server has stopped.
func (s *Server) FlushJoins() {
	j := s.joins
	j.mu.Lock()
	j.closed = true
	var recs []Record
	for id, e := range j.m {
		if e.rec == nil {
			continue // its main stream is still running and emits on its own
		}
		e.timer.Stop()
		delete(j.m, id)
		recs = append(recs, *e.rec)
	}
	j.mu.Unlock()
	for _, r := range recs {
		j.emit(r)
	}
	j.inflight.Wait()
}

// merge puts the observer's counts on the main stream's record.
func merge(rec Record, o *observedCounts) Record {
	rec.RequestBytes += o.requestBytes
	rec.ResponseChunks += o.responseChunks
	rec.ResponseBytes += o.responseBytes
	ws := o.ws
	rec.WebSocket = &ws
	rec.ObservabilityMode = true
	// The bodies did reach the processor, through the observer.
	rec.HeadersOnly = false
	if rec.Ended == "headers_only" {
		rec.Ended = "stream_closed"
	}
	return rec
}

// observe counts an observer stream's frames. It never answers: Envoy ignores answers in observability mode.
func (s *Server) observe(stream extprocv3.ExternalProcessor_ProcessServer, req *extprocv3.ProcessingRequest) error {
	t := &txn{rec: Record{WebSocket: &WSStats{}}}
	o := &observedCounts{}
	var id string
	for {
		switch v := req.Request.(type) {
		case *extprocv3.ProcessingRequest_RequestHeaders:
			id = headerMap(v.RequestHeaders.GetHeaders())["x-request-id"]
		case *extprocv3.ProcessingRequest_RequestBody:
			chunk := v.RequestBody.GetBody()
			o.requestBytes += len(chunk)
			t.wsChunk(&t.wsIn, chunk, true)
		case *extprocv3.ProcessingRequest_ResponseBody:
			chunk := v.ResponseBody.GetBody()
			o.responseChunks++
			o.responseBytes += len(chunk)
			t.wsChunk(&t.wsOut, chunk, false)
		}
		var err error
		// Envoy ends an observer stream with a reset as often as a clean close; either way it is over.
		if req, err = stream.Recv(); err != nil {
			break
		}
	}
	o.ws = *t.rec.WebSocket
	if id != "" {
		s.joins.observerDone(id, o)
	}
	return nil
}
