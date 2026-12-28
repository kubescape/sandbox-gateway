// Package gatewaysock serves the node controller's socket: GET /healthz/certs (routed by Envoy's health listener) and POST /v1/nosni-chains (Envoy's sniff filter only).
//
// Nothing here is authenticated: on -gateway-socket host:port anyone who reaches it could have chains and leaves minted.
package gatewaysock

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/kubescape/sandbox-gateway/internal/nosni"
)

// Certs is the body of GET /healthz/certs.
type Certs struct {
	// CanDecrypt is false when the node has no intermediate, or the one it
	// holds has less than one leaf lifetime left and no renewal has arrived.
	CanDecrypt bool `json:"canDecrypt"`
	// DecryptValidUntil is the earliest expiry among the leaves held and the
	// intermediate. Absent when there is no intermediate.
	DecryptValidUntil *time.Time `json:"decryptValidUntil,omitempty"`
	// RootFingerprint is the SHA-256, in hex, of the root the node's
	// intermediate chains to.
	RootFingerprint string `json:"rootFingerprint"`
	// StartedAt is when this pod took its blue/green color; node-agent hands the redirect to the newer pod.
	StartedAt *time.Time `json:"startedAt,omitempty"`
	// PodUID is this pod's UID: node-agent moves the redirect here only once this pod's outbound limit is attached.
	PodUID string `json:"podUID,omitempty"`
	// PolicyWithoutHTTP: the redirect listener accepts a pod that only policies without an http section select.
	// node-agent binds such a pod only when the gateway says so.
	PolicyWithoutHTTP bool `json:"policyWithoutHTTP,omitempty"`
}

// Handler serves the socket's routes.
type Handler struct {
	// Certs returns the certificate state for GET /healthz/certs.
	Certs func() Certs
	// Ready, when set, must return nil for GET /healthz/certs to answer: this pod's redirect listener is active.
	// Otherwise it answers 503, so node-agent never moves the redirect to a pod that cannot take it. It runs on every
	// request.
	Ready func(context.Context) error
	// NoSNIChains answers POST /v1/nosni-chains; nil leaves it unrouted.
	NoSNIChains http.Handler
}

// Mux returns the routes.
func (h *Handler) Mux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz/certs", h.certs)
	if h.NoSNIChains != nil {
		mux.Handle("POST "+nosni.Path, h.NoSNIChains)
	}
	return mux
}

// certs answers 200 when the node controller is up and Ready passes: the body
// says whether the node can decrypt. A node controller that is down, or a
// redirect listener Envoy did not bind, is what a failed probe of this path means.
func (h *Handler) certs(w http.ResponseWriter, r *http.Request) {
	if h.Ready != nil {
		if err := h.Ready(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
	}
	w.Header().Set("content-type", "application/json")
	var c Certs
	if h.Certs != nil {
		c = h.Certs()
	}
	_ = json.NewEncoder(w).Encode(c)
}
