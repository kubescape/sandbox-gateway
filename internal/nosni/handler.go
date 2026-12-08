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
	Destination string `json:"destination"` // ip:port, [ip6]:port
}

// response is the body of a 200.
type response struct {
	ServerName string `json:"serverName"`
}

// ParseRequest reads a request body: one destination, nothing else.
func ParseRequest(body []byte) (netip.AddrPort, error) {
	var req request
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return netip.AddrPort{}, err
	}
	if dec.More() {
		return netip.AddrPort{}, errors.New("trailing data")
	}
	dst, err := netip.ParseAddrPort(req.Destination)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if !Usable(dst) {
		return netip.AddrPort{}, ErrBadDestination
	}
	return dst, nil
}

// ServeHTTP answers POST /v1/nosni-chains: 200 once Envoy runs the chain, 400 for a bad
// destination, 429 at the cap or the rate limit, 503 when Envoy did not accept it in time.
// The sniff filter closes the held connection on anything but 200.
func (c *Chains) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err == nil && len(body) > maxBody {
		err = errors.New("body too large")
	}
	var dst netip.AddrPort
	if err == nil {
		dst, err = ParseRequest(body)
	}
	if err != nil {
		c.refusedBad.Add(1)
		http.Error(w, fmt.Sprintf("bad request: %v", err), http.StatusBadRequest)
		return
	}
	// The push waits at most AckTimeout; a little more covers the coalescing and the push itself.
	ctx, cancel := context.WithTimeout(r.Context(), c.cfg.AckTimeout+c.cfg.Coalesce+100*time.Millisecond)
	defer cancel()
	name, err := c.Add(ctx, dst)
	switch {
	case err == nil:
		w.Header().Set("content-type", "application/json")
		_ = json.NewEncoder(w).Encode(response{ServerName: name})
	case errors.Is(err, ErrBadDestination):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, ErrOverCap), errors.Is(err, ErrRateLimited):
		http.Error(w, err.Error(), http.StatusTooManyRequests)
	default:
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
	}
}
