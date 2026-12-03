// Command processor is the gateway's Envoy external processor (ext_proc). It
// attributes each request to a pod from the kernel connection table and
// node-agent's workload lookup and records it. This build has no provider
// registry, so it installs no evaluator, passes every request and reports the
// evaluator as unavailable. A build with a registry calls processor.Run (see
// pkg/processor).
package main

import "github.com/kubescape/sandbox-gateway/pkg/processor"

func main() { processor.Main() }
