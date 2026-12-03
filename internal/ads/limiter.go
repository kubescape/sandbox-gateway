package ads

import (
	"sync"
	"time"
)

// limiter is a token bucket that hands out waits instead of failing at once.
// A caller that would wait longer than maxDelay is refused and takes no token.
type limiter struct {
	rate     float64 // tokens per second; <= 0 means no limit
	burst    float64
	maxDelay time.Duration

	mu     sync.Mutex
	tokens float64
	last   time.Time
}

func newLimiter(rate float64, burst int, maxDelay time.Duration, now time.Time) *limiter {
	if burst < 1 {
		burst = 1
	}
	return &limiter{rate: rate, burst: float64(burst), maxDelay: maxDelay, tokens: float64(burst), last: now}
}

// reserve takes a token and returns how long to wait before using it. ok is
// false when the wait would pass maxDelay; no token is taken then.
func (l *limiter) reserve(now time.Time) (wait time.Duration, ok bool) {
	if l.rate <= 0 {
		return 0, true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.After(l.last) {
		l.tokens += now.Sub(l.last).Seconds() * l.rate
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		l.last = now
	}
	l.tokens--
	if l.tokens >= 0 {
		return 0, true
	}
	wait = time.Duration(-l.tokens / l.rate * float64(time.Second))
	if wait > l.maxDelay {
		l.tokens++
		return 0, false
	}
	return wait, true
}

// cancel gives back a token reserved but not used.
func (l *limiter) cancel() {
	if l.rate <= 0 {
		return
	}
	l.mu.Lock()
	l.tokens++
	if l.tokens > l.burst {
		l.tokens = l.burst
	}
	l.mu.Unlock()
}
