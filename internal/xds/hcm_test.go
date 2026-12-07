package xds

import (
	"testing"

	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
)

// The transaction id is the x-request-id, which is safe only while Envoy
// regenerates it on every pod request instead of keeping the client's.
func TestEnvoyRegeneratesTheRequestID(t *testing.T) {
	l, err := Config{}.Egress(pods())
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, fc := range l.GetFilterChains() {
		for _, f := range fc.GetFilters() {
			if f.GetName() != "envoy.filters.network.http_connection_manager" {
				continue
			}
			var hcm hcmv3.HttpConnectionManager
			if err := f.GetTypedConfig().UnmarshalTo(&hcm); err != nil {
				t.Fatal(err)
			}
			n++
			switch {
			case !hcm.GetUseRemoteAddress().GetValue():
				t.Errorf("chain %s: use_remote_address must be true", fc.GetName())
			case hcm.GetInternalAddressConfig() != nil:
				t.Errorf("chain %s: internal_address_config would let a pod keep its own x-request-id", fc.GetName())
			case hcm.GetPreserveExternalRequestId():
				t.Errorf("chain %s: preserve_external_request_id keeps the client's x-request-id", fc.GetName())
			case hcm.GetGenerateRequestId() != nil && !hcm.GetGenerateRequestId().GetValue():
				t.Errorf("chain %s: generate_request_id must not be false", fc.GetName())
			}
		}
	}
	if n < 2 {
		t.Fatalf("%d HTTP connection managers, want the TLS and HTTP chains", n)
	}
}
