package controller

import (
	"context"
	"sync/atomic"
	"time"
)

// BodiesPerRoute is what a processor answers when it needs only the bodies the policies show.
const BodiesPerRoute = "per-route"

// Bodies follows which bodies the processor says it needs; until it says per-route, every route streams.
type Bodies struct {
	Probe   func(context.Context) string // the processor's answer; empty when it did not answer
	Every   time.Duration                // 0 is 5s
	Changed func()                       // called after the answer changes; may be nil

	v atomic.Value
}

// PerRoute reports whether the processor last said it needs only the bodies the policies show.
func (b *Bodies) PerRoute() bool { s, _ := b.v.Load().(string); return s == BodiesPerRoute }

// Get returns the last answer, empty before the first.
func (b *Bodies) Get() string { s, _ := b.v.Load().(string); return s }

// Run asks the processor until ctx ends. No answer keeps the last one.
func (b *Bodies) Run(ctx context.Context) {
	every := b.Every
	if every <= 0 {
		every = 5 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if s := b.Probe(ctx); s != "" && s != b.Get() {
			b.v.Store(s)
			if b.Changed != nil {
				b.Changed()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
