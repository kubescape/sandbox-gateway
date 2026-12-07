package evaluator

import "net/http"

// Endpoint is what a provider registry says about a host.
type Endpoint struct {
	Provider string // policy slug, such as "anthropic" or "bedrock"
	Region   string // the region the host names, empty when none
	Regional bool   // the provider serves one endpoint per region
	// AccountScoped: the provider's model ids can name an account, as a
	// model ARN does.
	AccountScoped bool
}

// Registry is the provider knowledge the evaluator needs to resolve destClass
// and llm targets. Implementations must be safe for concurrent use.
type Registry interface {
	// Endpoint names the model provider a host serves inference for; ok is
	// false for any other host.
	Endpoint(host string) (e Endpoint, ok bool)
	// PathModel returns the model a request path carries, for providers that
	// put it there.
	PathModel(provider, path string) (model string, ok bool)
	// ModelSpellings returns the forms of a model id a model entry may match
	// (the id as sent included), and the account a model ARN names.
	ModelSpellings(provider, host, model string) (spellings []string, account string)
}

// BodyModelFields is implemented by a Registry whose providers name the model
// in a body field other than "model" on some routes.
type BodyModelFields interface {
	// BodyModelField returns the top-level body field that carries the model.
	BodyModelField(provider, path string) string
}

// ErrorShapes is implemented by a Registry that knows the providers' own error answers.
type ErrorShapes interface {
	// DenyResponse is the provider's 403 that its SDK raises without retrying; ok is false with no known shape.
	DenyResponse(provider, message string) (status int, headers http.Header, body []byte, ok bool)
	// StreamError is the provider's frame that ends a stream; ok is false with no known shape.
	StreamError(provider, message string) (frame []byte, ok bool)
}

// OverloadShapes is implemented by a Registry that knows the providers' own overload answers.
type OverloadShapes interface {
	// OverloadResponse is the provider's overload error, which its SDK retries; ok is false with no known shape.
	OverloadResponse(provider, message string) (status int, headers http.Header, body []byte, ok bool)
}

// noRegistry knows no provider: destClass and llm targets match nothing.
type noRegistry struct{}

func (noRegistry) Endpoint(string) (Endpoint, bool)        { return Endpoint{}, false }
func (noRegistry) PathModel(string, string) (string, bool) { return "", false }
func (noRegistry) ModelSpellings(_, _, model string) ([]string, string) {
	return []string{model}, ""
}

// noShapes knows no error shape.
type noShapes struct{}

func (noShapes) DenyResponse(string, string) (int, http.Header, []byte, bool) {
	return 0, nil, nil, false
}
func (noShapes) StreamError(string, string) ([]byte, bool) { return nil, false }
