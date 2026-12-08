// Package providers is the rule evaluator's provider registry, backed by armoapi-go's aiproviders.
package providers

import (
	"net/http"

	"github.com/armosec/armoapi-go/armotypes/aiproviders"
	"github.com/kubescape/sandbox-gateway/pkg/evaluator"
)

// Registry implements evaluator.Registry, evaluator.ErrorShapes and evaluator.OverloadShapes. It holds no state.
type Registry struct{}

var (
	_ evaluator.Registry        = Registry{}
	_ evaluator.ErrorShapes     = Registry{}
	_ evaluator.OverloadShapes  = Registry{}
	_ evaluator.BodyModelFields = Registry{}
)

// Endpoint names the hosted model provider a host serves inference for.
func (Registry) Endpoint(host string) (evaluator.Endpoint, bool) {
	e, ok := aiproviders.ClassifyGatewayEndpoint(host)
	return evaluator.Endpoint{Provider: e.Provider, Region: e.Region, Regional: e.Regional, AccountScoped: e.AccountScoped}, ok
}

// PathModel returns the model the path carries: Bedrock, Google, and the Azure OpenAI deployment.
func (Registry) PathModel(provider, path string) (string, bool) {
	return aiproviders.GatewayPathModel(provider, path)
}

// BodyModelField returns the body field naming the model, modelId on Bedrock async-invoke.
func (Registry) BodyModelField(provider, path string) string {
	return aiproviders.GatewayBodyModelField(provider, path)
}

// ModelSpellings returns the forms a model entry may match and a model ARN's account.
func (Registry) ModelSpellings(provider, host, model string) ([]string, string) {
	return aiproviders.GatewayModelSpellings(provider, host, model)
}

// DenyResponse is the provider's own 403.
func (Registry) DenyResponse(provider, message string) (int, http.Header, []byte, bool) {
	return aiproviders.GatewayDenyResponse(provider, message)
}

// StreamError is the provider's own frame that ends a stream.
func (Registry) StreamError(provider, message string) ([]byte, bool) {
	return aiproviders.GatewayStreamError(provider, message)
}

// OverloadResponse is the provider's own overload error.
func (Registry) OverloadResponse(provider, message string) (int, http.Header, []byte, bool) {
	return aiproviders.GatewayOverloadResponse(provider, message)
}
