package xds

import (
	"testing"
	"time"

	extprocfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"

	"github.com/kubescape/sandbox-gateway/internal/extproc"
)

// The observer only watches: off unless a route turns it on, never waited on, never failing a request, and joined by the processor.
func TestTheObserverOnlyWatches(t *testing.T) {
	l, err := Config{}.Egress(pods(), nil)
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
			fs := hcm.GetHttpFilters()
			if len(fs) != 3 || fs[0].GetName() != "envoy.filters.http.ext_proc" || fs[1].GetName() != ObserverFilter {
				t.Fatalf("chain %s: filters %v", fc.GetName(), fs)
			}
			var main, obs extprocfilterv3.ExternalProcessor
			if err := fs[0].GetTypedConfig().UnmarshalTo(&main); err != nil {
				t.Fatal(err)
			}
			if err := fs[1].GetTypedConfig().UnmarshalTo(&obs); err != nil {
				t.Fatal(err)
			}
			m := obs.GetProcessingMode()
			switch {
			case main.GetObservabilityMode() || main.GetFailureModeAllow():
				t.Errorf("chain %s: the main filter must wait for the processor and fail closed", fc.GetName())
			case !fs[1].GetDisabled() || !obs.GetObservabilityMode() || !obs.GetFailureModeAllow():
				t.Errorf("chain %s: observer disabled %v, observability %v, fail open %v", fc.GetName(), fs[1].GetDisabled(), obs.GetObservabilityMode(), obs.GetFailureModeAllow())
			case obs.GetDeferredCloseTimeout().AsDuration() != extproc.ObserverCloseTimeout:
				t.Errorf("chain %s: deferred_close_timeout %v, the processor waits for %v", fc.GetName(), obs.GetDeferredCloseTimeout().AsDuration(), extproc.ObserverCloseTimeout)
			case m.GetRequestHeaderMode() != extprocfilterv3.ProcessingMode_SEND || m.GetRequestBodyMode() != extprocfilterv3.ProcessingMode_STREAMED ||
				m.GetResponseBodyMode() != extprocfilterv3.ProcessingMode_STREAMED: // the only body mode observability mode sends
				t.Errorf("chain %s: observer mode %v", fc.GetName(), m)
			case obs.GetGrpcService().GetEnvoyGrpc().GetClusterName() != main.GetGrpcService().GetEnvoyGrpc().GetClusterName():
				t.Errorf("chain %s: the observer goes to another processor", fc.GetName())
			}
			n++
		}
	}
	if n < 2 {
		t.Fatalf("%d HTTP connection managers", n)
	}
	if ObservedHeader != extproc.ObservedHeader {
		t.Fatalf("routes mark %q, the processor reads %q", ObservedHeader, extproc.ObservedHeader)
	}
}

// Envoy's message_timeout must be the bound the processor checks its header-answer budget against.
func TestTheMessageTimeoutIsTheProcessorsBound(t *testing.T) {
	l, err := Config{}.Egress(pods(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var hcm hcmv3.HttpConnectionManager
	if err := l.GetFilterChains()[0].GetFilters()[0].GetTypedConfig().UnmarshalTo(&hcm); err != nil {
		t.Fatal(err)
	}
	var ep extprocfilterv3.ExternalProcessor
	if err := hcm.GetHttpFilters()[0].GetTypedConfig().UnmarshalTo(&ep); err != nil {
		t.Fatal(err)
	}
	if got := ep.GetMessageTimeout().AsDuration(); got != extproc.MessageTimeout || got < extproc.HeaderAnswerBudget(0) {
		t.Fatalf("message_timeout %v, processor bound %v, default budget %v", got, extproc.MessageTimeout, extproc.HeaderAnswerBudget(0))
	}
	// Negative control: the 200ms Envoy default would not hold one evaluator call.
	if extproc.HeaderAnswerBudget(0) <= 200*time.Millisecond {
		t.Fatal("the budget is no longer than Envoy's default")
	}
}

// The transaction id is the x-request-id, which is safe only while Envoy
// regenerates it on every pod request instead of keeping the client's.
func TestEnvoyRegeneratesTheRequestID(t *testing.T) {
	l, err := Config{}.Egress(pods(), nil)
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
