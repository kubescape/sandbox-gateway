package capture

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/kubescape/sandbox-gateway/pkg/plugin"
)

// Direction is which way a fragment's bytes went.
type Direction string

const (
	Request  Direction = "request"
	Response Direction = "response"
)

// Part is which part of a message a fragment carries.
type Part string

const (
	Headers Part = "headers"
	Body    Part = "body"
)

// Fragment is one piece of a captured transaction. Header fragments hold an
// HTTP/1.1 header block with credential headers masked; body fragments hold
// body bytes as they arrived.
type Fragment struct {
	Direction   Direction
	Part        Part
	Sequence    uint32 // per transaction, from 0
	EndOfStream bool   // the last body fragment of its direction
	CapturedAt  time.Time
	Data        []byte
}

// Transaction is one captured request and response.
type Transaction struct {
	ID                           string // Envoy's request id; the verdict record carries the same one
	Workload                     plugin.Workload
	Protocol, Host, Method, Path string
	Level                        Level
	Truncated                    bool // a body went over the transaction cap
	Fragments                    []Fragment
}

// Exporter receives each finished transaction. Export is called on the
// request path, so it must return quickly and must not keep tx.Fragments'
// data past the call unless it copies it.
type Exporter interface {
	Export(ctx context.Context, tx Transaction)
}

// Nop drops every transaction.
type Nop struct{}

func (Nop) Export(context.Context, Transaction) {}

// Log logs one line per transaction, with no header or body content. A nil
// Logger means slog.Default().
type Log struct{ Logger *slog.Logger }

func (l Log) Export(ctx context.Context, tx Transaction) {
	n := 0
	for _, f := range tx.Fragments {
		n += len(f.Data)
	}
	log := l.Logger
	if log == nil {
		log = slog.Default()
	}
	log.DebugContext(ctx, "captured transaction", "transaction_id", tx.ID, "level", tx.Level,
		"fragments", len(tx.Fragments), "bytes", n, "truncated", tx.Truncated)
}

// Recorder builds the fragments of one transaction. A nil Recorder records
// nothing, so callers need no checks. It is not safe for concurrent use.
type Recorder struct {
	p     *Policy
	tx    Transaction
	bytes int
	ended map[Direction]bool
	now   func() time.Time
}

// Begin starts a transaction, or returns nil when its level is none.
func (p *Policy) Begin(id, protocol, host, method, path string, w plugin.Workload) *Recorder {
	l := p.Level(protocol, host, path)
	if l == LevelNone {
		return nil
	}
	return &Recorder{p: p, ended: map[Direction]bool{}, now: time.Now, tx: Transaction{
		ID: id, Workload: w, Protocol: protocol, Host: normalizeHost(host), Method: method, Path: path, Level: l,
	}}
}

// Headers records one header block. start is the request or status line.
func (r *Recorder) Headers(d Direction, start string, h http.Header) {
	if r == nil {
		return
	}
	r.add(Fragment{Direction: d, Part: Headers, Data: r.p.headerBlock(start, h)})
}

// Body records a body chunk at level full, split at the fragment cap and cut
// at the transaction cap.
func (r *Recorder) Body(d Direction, chunk []byte, eos bool) {
	if r == nil || r.tx.Level != LevelFull || r.ended[d] {
		return
	}
	if room := r.p.maxTx - r.bytes; len(chunk) > room {
		chunk, eos = chunk[:max(room, 0)], true
		r.tx.Truncated = true
	}
	for {
		n := min(len(chunk), r.p.maxFrag)
		last := n == len(chunk)
		if n > 0 || (last && eos) {
			r.bytes += n
			r.add(Fragment{Direction: d, Part: Body, EndOfStream: last && eos, Data: append([]byte(nil), chunk[:n]...)})
		}
		chunk = chunk[n:]
		if last {
			break
		}
	}
	if eos {
		r.ended[d] = true
	}
}

// Finish returns the transaction; the Recorder is done with it.
func (r *Recorder) Finish() (Transaction, bool) {
	if r == nil {
		return Transaction{}, false
	}
	return r.tx, true
}

func (r *Recorder) add(f Fragment) {
	f.Sequence = uint32(len(r.tx.Fragments)) //nolint:gosec // bounded by the transaction cap
	f.CapturedAt = r.now()
	r.tx.Fragments = append(r.tx.Fragments, f)
}
