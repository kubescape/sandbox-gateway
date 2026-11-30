#!/usr/bin/env bash
# The node status writer against a real API server in kind: it creates and updates
# its object as the node controller's service account, and another account is refused.
set -euo pipefail
cd "$(dirname "$0")/../.."
CLUSTER=sandbox-gateway-nodestatus
KIND=(go run sigs.k8s.io/kind@v0.27.0)
KUBECONFIG_FILE=$(mktemp)

cleanup() {
  "${KIND[@]}" delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
  rm -f "$KUBECONFIG_FILE"
}
trap cleanup EXIT

go mod download github.com/kubescape/storage
"${KIND[@]}" create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG_FILE" --wait 120s

# pipefail: without it the status is tee's. The greps fail the run if a test was skipped.
set -o pipefail
NODESTATUS_KUBECONFIG="$KUBECONFIG_FILE" go test -count=1 -v -tags apiserver ./internal/nodestatus/ | tee nodestatus.out
grep -q -- '--- PASS: TestNodeControllerAccountCreatesAndUpdatesTheStatus' nodestatus.out
grep -q -- '--- PASS: TestOtherAccountsCannotWriteTheStatus' nodestatus.out
rm -f nodestatus.out
