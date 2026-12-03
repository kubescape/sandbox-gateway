package evaluator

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

// noRegistry knows no provider: destClass and llm targets match nothing.
type noRegistry struct{}

func (noRegistry) Endpoint(string) (Endpoint, bool)        { return Endpoint{}, false }
func (noRegistry) PathModel(string, string) (string, bool) { return "", false }
func (noRegistry) ModelSpellings(_, _, model string) ([]string, string) {
	return []string{model}, ""
}
