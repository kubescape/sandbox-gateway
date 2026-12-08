package nosni

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"time"
)

// Path is where the sniff filter asks for a chain.
const Path = "/v1/nosni-chains"

// maxBody bounds the request body; a destination is under 64 bytes.
const maxBody = 512

// request is the body of POST /v1/nosni-chains.
type request struct {
	Destination string `json:"destination"`          // ip:port, [ip6]:port
	Source      string `json:"source,omitempty"`     // the pod's address, for its quota
	TimeoutMs   int64  `json:"timeout_ms,omitempty"` // how long the filter still waits
}

// Request is a parsed ask for a chain.
type Request struct {
	Destination netip.AddrPort
	Source      netip.Addr    // invalid when not sent: no per-source quota then
	Timeout     time.Duration // 0 when not sent
}

// response is the body of a 200.
type response struct {
	ServerName string `json:"serverName"`
}

// ParseRequest reads a request body: one JSON object, nothing after it.
func ParseRequest(body []byte) (Request, error) {
	var req request
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return Request{}, err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Request{}, errors.New("trailing data")
	}
	dst, err := netip.ParseAddrPort(req.Destination)
	if err != nil {
		return Request{}, err
	}
	if !Usable(dst) {
		return Request{}, ErrBadDestination
	}
	out := Request{Destination: dst}
	if req.Source != "" {
		if out.Source, err = netip.ParseAddr(req.Source); err != nil || out.Source.Zone() != "" {
			return Request{}, fmt.Errorf("bad source %q", req.Source)
		}
		out.Source = out.Source.Unmap()
	}
	if req.TimeoutMs < 0 || req.TimeoutMs > 60_000 {
		return Request{}, fmt.Errorf("bad timeout_ms %d", req.TimeoutMs)
	}
	out.Timeout = time.Duration(req.TimeoutMs) * time.Millisecond
	return out, nil
}

// ServeHTTP answers 200 once Envoy runs the chain, 400 for a bad body, 429 at a cap or the rate limit, else 503.
func (c *Chains) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err == nil && len(body) > maxBody {
		err = errors.New("body too large")
	}
	var req Request
	if err == nil {
		req, err = ParseRequest(body)
	}
	if err != nil {
		c.refusedBad.Add(1)
		http.Error(w, fmt.Sprintf("bad request: %v", err), http.StatusBadRequest)
		return
	}
	// Answer before the filter gives up, so a late 200 never lands on a closed socket.
	ctx, cancel := context.WithTimeout(r.Context(), c.deadline(req.Timeout))
	defer cancel()
	name, err := c.AddFrom(ctx, req.Destination, req.Source)
	switch {
	case err == nil:
		w.Header().Set("content-type", "application/json")
		_ = json.NewEncoder(w).Encode(response{ServerName: name})
	case errors.Is(err, ErrBadDestination):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, ErrOverCap), errors.Is(err, ErrOverQuota), errors.Is(err, ErrRateLimited):
		http.Error(w, err.Error(), http.StatusTooManyRequests)
	default:
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
	}
}
