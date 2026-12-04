package evaluator

import (
	"encoding/json"
	"net/http"
)

// OverloadMessage is the message of every overload answer.
const OverloadMessage = "the sandbox gateway is overloaded; retry later"

// OverloadResponse is the answer to a request to host shed under overload:
// the provider's own overload error when r knows one, else a generic JSON 503.
// Both are retried by the SDKs. r may be nil.
func OverloadResponse(r Registry, host string) (status int, headers http.Header, body []byte) {
	if shapes, ok := r.(OverloadShapes); ok {
		if provider, ok := ProviderOf(r, host); ok {
			if st, h, b, ok := shapes.OverloadResponse(provider, OverloadMessage); ok {
				return st, h, b
			}
		}
	}
	body, _ = json.Marshal(map[string]any{"error": map[string]string{"type": "sandbox_gateway_overloaded", "message": OverloadMessage}})
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("Retry-After", "2")
	return http.StatusServiceUnavailable, h, body
}

// ProviderOf names the model provider host serves inference for; r may be nil.
func ProviderOf(r Registry, host string) (string, bool) {
	if r == nil {
		return "", false
	}
	ep, ok := r.Endpoint(normalizeHost(host))
	return ep.Provider, ok
}
