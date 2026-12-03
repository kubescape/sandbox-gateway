// Command processor is the gateway's Envoy external processor (ext_proc). It
// attributes each request to a pod from the kernel connection table and
// node-agent's workload lookup, judges it with the rule evaluator and records
// it. This build has no provider registry and logs captured transactions; a
// build that adds them calls processor.Run (see pkg/processor).
package main

import "github.com/kubescape/sandbox-gateway/pkg/processor"

func main() { processor.Main() }
