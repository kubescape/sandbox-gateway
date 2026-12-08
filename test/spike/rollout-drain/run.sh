#!/usr/bin/env bash
# Rollout-drain spike: does a surge rollout of the gateway DaemonSet keep new connections, held
# streams and node-agent's health probe whole? See docs/spikes/2026-11-30-rollout-drain.md.
#
#   MODE=surge   ROLLOUTS=5 test/spike/rollout-drain/run.sh    maxSurge 1, preStop drain
#   MODE=control ROLLOUTS=2 test/spike/rollout-drain/run.sh    kill-then-start (the default strategy)
#
# Knobs: TAG (image tag; built from this checkout), HOLD (seconds the old pod drains), MIGRATE=1
# (net.ipv4.tcp_migrate_req on the node), GRACEFUL=1 (old Envoy keeps accepting while it drains),
# HOSTPORT=1 (declare the listener as a container port), LONG (long stream), RATE (new connections a second).
set -euo pipefail
cd "$(dirname "$0")/../../.."
SPIKE=test/spike/rollout-drain
MODE=${MODE:-surge}
ROLLOUTS=${ROLLOUTS:-5}
TAG=${TAG:-spike}
HOLD=${HOLD:-30}
LONG=${LONG:-120s}
MIGRATE=${MIGRATE:-0}
CLUSTER=${CLUSTER:-sub9952-drain}
NODE="$CLUSTER-control-plane"
OUT=${OUT:-$SPIKE/out/$MODE-$(date +%H%M%S)}
# Every call names the kind cluster's context, so nothing here touches another cluster.
KUBECTL=(kubectl --context "kind-$CLUSTER")
K=("${KUBECTL[@]}" -n spike)
mkdir -p "$OUT"
# Millisecond UTC timestamps; macOS date has no %N.
DATE=date; command -v gdate >/dev/null && DATE=gdate

if [ "${SKIP_BUILD:-0}" != 1 ]; then
  echo "--- images ($TAG)"
  docker build -q -f build/Dockerfile.node-controller --build-arg image_version="$TAG" -t "sandbox-gateway/node-controller:$TAG" .
  docker build -q -f build/Dockerfile.processor --build-arg image_version="$TAG" -t "sandbox-gateway/processor:$TAG" .
  docker build -q -f test/Dockerfile -t "sandbox-gateway/test-fixtures:$TAG" .
  docker build -q -f $SPIKE/Dockerfile -t sandbox-gateway/spike-drain:dev .
  docker tag "sandbox-gateway/test-fixtures:$TAG" sandbox-gateway/test-fixtures:spike
fi

if ! kind get clusters | grep -qx "$CLUSTER"; then
  echo "--- cluster"
  kind create cluster --name "$CLUSTER" --config $SPIKE/kind.yaml --wait 120s
  docker exec "$NODE" sh -c 'mount | grep -q "on /sys/fs/bpf type bpf" || mount -t bpf bpf /sys/fs/bpf'
fi
kind load docker-image --name "$CLUSTER" "sandbox-gateway/node-controller:$TAG" "sandbox-gateway/processor:$TAG" \
  "sandbox-gateway/test-fixtures:$TAG" sandbox-gateway/test-fixtures:spike sandbox-gateway/spike-drain:dev envoyproxy/envoy:v1.40.2
docker exec "$NODE" sysctl -w net.ipv4.tcp_migrate_req="$MIGRATE"

echo "--- CRDs, base"
go mod download github.com/kubescape/storage
STORAGE=$(go list -m -f '{{.Dir}}' github.com/kubescape/storage)
for crd in sandboxpolicy clustersandboxpolicy sandboxgatewaynodestatus; do
  "${KUBECTL[@]}" apply -f "$STORAGE/artifacts/sandboxpolicy/$crd.crd.yaml"
done
"${KUBECTL[@]}" wait --for condition=established --timeout 60s crd/sandboxpolicies.kubescape.io crd/sandboxgatewaynodestatuses.kubescape.io
"${KUBECTL[@]}" apply -f $SPIKE/base.yaml
"${K[@]}" wait --for=jsonpath='{.status.phase}'=Succeeded pod/pinmaps --timeout 120s

# The shipped bootstrap plus the upstream cluster the node controller routes decrypted TLS requests to (--tls-cluster).
{
  cat deploy/envoy/envoy.yaml
  cat <<'YAML'

  - name: upstream
    type: STATIC
    connect_timeout: 1s
    load_assignment:
      cluster_name: upstream
      endpoints: [{ lb_endpoints: [{ endpoint: { address: { socket_address: { address: 10.96.200.10, port_value: 8080 } } } }] }]
YAML
} > "$OUT/envoy.yaml"
"${K[@]}" create configmap gateway --from-file=envoy.yaml="$OUT/envoy.yaml" \
  --from-file=policies.yaml=test/integration/policies.yaml --dry-run=client -o yaml | "${K[@]}" apply -f -

echo "--- gateway ($MODE)"
render() {
  local surge=1 unavail=0 grace=$((HOLD + 15)) graceful=""
  [ "${GRACEFUL:-0}" = 1 ] && graceful=", -graceful"
  local filter='# drain$'
  if [ "$MODE" = control ]; then surge=0; unavail=1; grace=30; filter='# drain$'; fi
  sed -e "s/@MAX_SURGE@/$surge/; s/@MAX_UNAVAILABLE@/$unavail/; s/@GRACE@/$grace/; s/@TAG@/$TAG/" \
      -e "s/@HOLD_PLUS@/$((HOLD + 3))/; s/@HOLD@/$HOLD/; s/@DRAIN_TIME@/$HOLD/; s/ @GRACEFUL@/$graceful/" $SPIKE/gateway.yaml |
    { if [ "$MODE" = control ]; then grep -v "$filter"; else cat; fi; } |
    { if [ "${HOSTPORT:-0}" = 1 ]; then cat; else grep -v '# hostport$'; fi; }
}
render > "$OUT/gateway.yaml"
"${K[@]}" apply -f "$OUT/gateway.yaml"
"${K[@]}" rollout status ds/gateway --timeout 180s

echo "--- client"
docker exec "$NODE" sh -c 'rm -f /var/log/spike/events.jsonl /var/log/spike/drain.jsonl'
"${K[@]}" delete pod loadgen --ignore-not-found --wait
sed "s/@LONG@/$LONG/; s/@RATE@/${RATE:-50}/" $SPIKE/loadgen.yaml | "${K[@]}" apply -f -
"${K[@]}" wait --for=condition=Ready pod/loadgen --timeout 60s
sleep 25

# Pod transitions with timestamps, for the timeline.
"${K[@]}" get pods -l app=gateway -w --output-watch-events --no-headers \
  -o custom-columns=NAME:.metadata.name,PHASE:.status.phase,READY:.status.containerStatuses[*].ready,DEL:.metadata.deletionTimestamp |
  while read -r line; do echo "$($DATE -u +%H:%M:%S.%3N) $line"; done > "$OUT/pods.log" &
WATCH=$!
trap 'kill $WATCH 2>/dev/null || true' EXIT

: > "$OUT/windows.jsonl"
for i in $(seq "$ROLLOUTS"); do
  old=$("${K[@]}" get pods -l app=gateway -o go-template='{{range .items}}{{if not .metadata.deletionTimestamp}}{{.metadata.name}}{{"\n"}}{{end}}{{end}}' | head -1)
  start=$($DATE -u +%Y-%m-%dT%H:%M:%S.%3NZ)
  echo "--- rollout $i (old pod $old)"
  "${K[@]}" rollout restart ds/gateway
  "${K[@]}" rollout status ds/gateway --timeout $((HOLD + 180))s
  "${K[@]}" wait --for=delete "pod/$old" --timeout $((HOLD + 60))s
  sleep 5
  end=$($DATE -u +%Y-%m-%dT%H:%M:%S.%3NZ)
  echo "{\"name\":\"$MODE-$i\",\"start\":\"$start\",\"end\":\"$end\"}" >> "$OUT/windows.jsonl"
  # Let the streams cut by the old pod restart on the new one before the next rollout.
  sleep 15
done
sleep 2

echo "--- after the rollouts: the shared socket directory"
docker exec "$NODE" ls -la /run/kubescape-sandbox | tee "$OUT/sockets.txt"
"${K[@]}" delete pod loadgen --wait
docker cp "$NODE:/var/log/spike/events.jsonl" "$OUT/events.jsonl"
docker cp "$NODE:/var/log/spike/drain.jsonl" "$OUT/drain.jsonl" 2>/dev/null || : > "$OUT/drain.jsonl"
"${K[@]}" logs ds/gateway -c envoy --tail 200 > "$OUT/envoy-new.log" || true
go run ./$SPIKE/loadgen summarize --events "$OUT/events.jsonl" --windows "$OUT/windows.jsonl" --drains "$OUT/drain.jsonl" | tee "$OUT/summary.txt"
echo "results in $OUT"
