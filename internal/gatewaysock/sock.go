// Package gatewaysock is the node controller's HTTP interface on its unix
// socket.
//
//	GET  /healthz/certs     whether the node can decrypt, and until when
//	POST /v1/nosni-chains   a chain for a destination's ClientHellos with no SNI (package nosni)
//
// node-agent does not read it from this socket: Envoy's health listener
// routes its /healthz/certs path here. Only Envoy's sniff filter posts to
// /v1/nosni-chains; the health listener routes no other path here, so pods
// cannot reach it.
package gatewaysock

import (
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
}

// Handler serves the socket's routes.
type Handler struct {
	// Certs returns the certificate state for GET /healthz/certs.
	Certs func() Certs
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

// certs always answers 200 when the node controller is up: the body says
// whether the node can decrypt. A node controller that is down is what a
// failed probe of this path means.
func (h *Handler) certs(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("content-type", "application/json")
	var c Certs
	if h.Certs != nil {
		c = h.Certs()
	}
	_ = json.NewEncoder(w).Encode(c)
}
