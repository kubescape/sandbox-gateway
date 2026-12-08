// Command processor is the gateway's Envoy external processor (ext_proc). It
// attributes each request to a pod from the kernel connection table and
// node-agent's workload lookup, judges it with the rule evaluator and the
// provider registry in pkg/providers, and records it. A build that adds an
// exporter calls processor.Run (see pkg/processor).
package main

import "github.com/kubescape/sandbox-gateway/pkg/processor"

func main() { processor.Main() }
