#!/usr/bin/env bash
# One streamed call through Envoy to the mock provider.
# Pass: the client, trusting only the gateway CA, reads the whole stream (end_turn), and the
# processor's transaction record shows it parsed the same stream and named the pod. The
# processor runs a test evaluator: a request for "denied-model" gets its 403, gzip-encoded too. Refusals
# checked too: a source that is no pod on the node, a connection with no recorded
# destination, and a connection that is not in the connection table. A client must not be
# able to choose the address the processor looks it up by, with an X-Forwarded-For header
# or a PROXY protocol header. The shipped processor image must refuse to start without the
# kernel tables.
#
# The node controller's rules are watched too: a leaf minted on demand for any SNI over
# ADS, an in-cluster service name included; a refused name, an IP-literal SNI and a ClientHello with no SNI failing at once; a
# handshake whose leaf never comes bounded by transport_socket_connect_timeout; the plain
# HTTP and L4 chains to the original destination; the health listener's three paths; leaf
# renewal; a node controller restart under a live connection; a node controller outage; a
# change of root; and the name cap. Under overload the health listener still answers, Envoy
# sheds requests, a pod over its request limit gets the provider's overload error, and the
# node status says overloaded. Last, the body mode per route: a capture config change
# reaches Envoy over RDS and a live stream survives it, while a changed chain cuts one; a
# headers-only route sends the processor no body and does not ask for identity; and the
# capture config's first match holds where Envoy's domain precedence would differ. The access
# log reaches the node controller, and a name with a long stream is kept past the idle time
# while an idle one is released. The failure reports: a pinned client, Redis over TLS, a
# handshake closed with nothing sent, a refused name and an mTLS upstream each land in their
# bucket for their pod and host; a flood stays within the caps; and with the node controller
# down, or with a bootstrap from before the access_log cluster, Envoy's memory stays flat.
#
# Protocol detection, in both modes: a request line over 8 KiB reaches the HTTP chain, a split
# ClientHello gets its leaf, a mixed-case SNI gets one lowercase leaf. With the module only
# (LISTENER_FILTER=stock skips these): CR/LF before a request line reaches the HTTP chain,
# TLS-looking bytes that are not a ClientHello and a ClientHello that stalls never reach L4,
# and a panic closes only its own connection.
#
# Late bytes on the L4 chains, module only: server-first learning, STARTTLS, late TLS and HTTP
# in audit and in enforce, a ClientHello behind a PROXY header and a lenient request line, echo
# untouched, a panic, and a mode change that drains nothing.
#
# IPv6, in both modes: both listeners bind [::] and IPv4 pods still match; an IPv6 pod's TLS, plain
# HTTP and L4 reach its IPv6 original destination (SOL_IPV6), an unknown IPv6 source is refused on
# both listeners, and (module only) no SNI to an IPv6 destination gets its ip6- chain, and a
# dual-stack pod's mode change moves both its addresses in place.
#
# SDK=1 runs the SDK job instead: the processor removes the first tool or
# function call of each response (-remove-first-tool), and the Python and Node
# provider SDKs stream three scenarios through Envoy, trusting only the gateway
# CA. test/sdk/check.py checks what they saw.
#
# MCP=1 runs the MCP job instead: the processor runs the rule evaluator of
# pkg/evaluator, and the official Python MCP SDK opens sessions through Envoy.
# In audit an unapproved server works and its records say would_deny; in enforce
# it fails with the JSON-RPC error -32003, which the SDK raises without
# retrying, while the approved server works; a server no rule names gets the
# mcp default; and with a headers-only capture config the deny still answers
# the call by its id, because MCP-shaped requests stream, and a JSON-RPC POST
# without the MCP headers is still caught, because the node's MCP confinement
# streams JSON POSTs. Needs jq.
#
# NETNS=1 runs the netns job instead: the node controller with -netns-upstream, and Envoy
# (test/netns) as uid 101 with no capability and the netns shim, next to four pods' network
# namespaces and a stand-in connector that comes up after Envoy's start (run-envoy.sh waits for it,
# and refuses to start Envoy while none serves). Two pods at once, 200 connections each (100 over IPv6), on
# the L4, HTTP and TLS chains: the destination sees each pod's own address, never the other's or
# the node's. A pod the connector has no connection for, and one whose link dangles, gets no
# upstream at all, and while the connector restarts new connections fail and then recover. Negative controls: without the shim Envoy gets no upstream; with envoy.string
# and pools shared across connections, one pod's upstream connection serves the other, and with
# envoy.hashable_string it does not. Needs jq.
set -euo pipefail
cd "$(dirname "$0")"
export ENVOY_VERSION="${ENVOY_VERSION:-v1.40.2}"
export IT_TAG="${IT_TAG:-it}"
COMPOSE=(docker compose -p "${IT_PROJECT:-sandbox-gateway-it}" -f compose.yaml)

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "--- logs (failure)"; "${COMPOSE[@]}" logs --no-color --tail 80 || true
  fi
  # Every profile, or the netns job's Envoy stays up and joins the next run's ADS stream.
  "${COMPOSE[@]}" --profile '*' down -v --remove-orphans >/dev/null 2>&1 || true
  exit "$status"
}
trap cleanup EXIT

./make-envoy-config.sh
# The node with l4-audit-pod in enforce, for the mode change check (IT_VIEW).
sed 's/mode: audit # run.sh flips this/mode: enforce/' node.yaml > generated/node-flipped.yaml
grep -q 'name: l4-flip' generated/node-flipped.yaml
! grep -q 'run.sh flips this' generated/node-flipped.yaml
# The node with it-pod under MCP confinement (default mcp: deny), for the MCP job's routes (IT_VIEW).
awk '/name: agent}/ {agent = 1} agent && /mcp: allow/ && !done {sub(/mcp: allow/, "mcp: deny"); done = 1} {print}' node.yaml > generated/node-mcp.yaml
[ "$(diff node.yaml generated/node-mcp.yaml | grep -c '^>')" = 1 ]
grep -A8 'name: agent}' generated/node-mcp.yaml | grep -q 'mcp: deny'
# The netns job's pods (test/netns/setup.sh), for IT_VIEW: a and b have links, c none, d a dangling one.
{
  cat node.yaml
  for p in a:1 b:2 c:3 d:4; do
    printf -- '---\napiVersion: v1\nkind: Pod\nmetadata: {namespace: it, name: netns-pod-%s, labels: {app: other}}\n' "${p%:*}"
    printf 'spec: {nodeName: it-node}\nstatus: {phase: Running, podIPs: [{ip: 10.99.%s.2}, {ip: "fd99:%s::2"}]}\n' "${p#*:}" "${p#*:}"
  done
} > generated/node-netns.yaml
mkdir -p generated/capture
rm -f generated/capture/config.json # no capture config at start: every route streams
"${COMPOSE[@]}" build

if [ "${SDK:-}" = 1 ]; then
  export IT_POLICIES=./policies-sdk.yaml PROCESSOR_EDIT=--remove-first-tool
  "${COMPOSE[@]}" --profile sdk build sdk-python sdk-node
  "${COMPOSE[@]}" up -d
  for _ in $(seq 1 60); do
    "${COMPOSE[@]}" logs --no-color origdst 2>/dev/null | grep -q 'attached: SO_ORIGINAL_DST' && break
    sleep 1
  done
  # Envoy gets its listeners from the node controller after it starts. streamcheck
  # retries until a streamed call goes through as it-pod; the SDK clients try once.
  echo "--- the redirect listener serves it-pod"
  "${COMPOSE[@]}" run --rm -T client streamcheck --addr envoy:18443 --ca /certs/ca.crt --wait 60s >/dev/null
  echo "--- SDKs on streams with the first tool call removed"
  "${COMPOSE[@]}" --profile sdk run --rm -T sdk-python > generated/sdk-python.jsonl
  "${COMPOSE[@]}" --profile sdk run --rm -T sdk-node > generated/sdk-node.jsonl
  cat generated/sdk-python.jsonl generated/sdk-node.jsonl
  echo "--- an edited response that ends in trailers keeps its last event"
  # s4-a-trailers: the tool is removed, the last event's blank line is a lone CR, and the
  # body ends with a trailer, so the processor must flush the editor before the trailers.
  "${COMPOSE[@]}" run --rm -T client streamcheck --addr envoy:18443 --ca /certs/ca.crt \
    --model s4-a-trailers | tee generated/trailers.json
  grep -q '"message_stop":true' generated/trailers.json
  sleep 1
  "${COMPOSE[@]}" logs --no-color --no-log-prefix processor | grep '"msg":"transaction"' | tail -1 | tee generated/trailers-record.json
  grep -q '"ended":"trailers"' generated/trailers-record.json

  "${COMPOSE[@]}" --profile sdk run --rm -T -v "$PWD/generated:/out:ro" sdk-python \
    python check.py /out/sdk-python.jsonl /out/sdk-node.jsonl
  echo "PASS"
  exit 0
fi

if [ "${MCP:-}" = 1 ]; then
  # The node controller sees it-pod under MCP confinement too, so its routes stream JSON POSTs.
  export PROCESSOR_EVALUATOR=--open-evaluator IT_POLICIES=./policies-mcp.yaml IT_VIEW=node-mcp.yaml
  sed 's/mode: audit/mode: enforce/' policies-mcp.yaml > generated/policies-mcp-enforce.yaml
  grep -q 'mode: enforce' generated/policies-mcp-enforce.yaml
  ! grep -q 'mode: audit' generated/policies-mcp-enforce.yaml
  "${COMPOSE[@]}" --profile mcp build mcp-client
  "${COMPOSE[@]}" up -d
  for _ in $(seq 1 60); do
    "${COMPOSE[@]}" logs --no-color origdst 2>/dev/null | grep -q 'attached: SO_ORIGINAL_DST' && break
    sleep 1
  done
  fail() { echo "FAIL: $*"; exit 1; }
  # policies FILE HOST: restarts the processor on FILE, then waits until HOST answers through the gateway.
  # Exported, and --no-deps below, so a later run does not recreate the processor on another file.
  policies() {
    export IT_POLICIES=$1
    "${COMPOSE[@]}" up -d --force-recreate --no-deps processor >/dev/null 2>&1
    "${COMPOSE[@]}" --profile mcp run --rm -T --no-deps mcp-client wait "$2"
  }
  # mcp HOST JQ: the SDK's outcome for a session to HOST passes JQ.
  mcp() {
    local out
    out="$("${COMPOSE[@]}" --profile mcp run --rm -T --no-deps mcp-client "$1")"
    echo "$out"
    jq -e "$2" <<<"$out" >/dev/null || fail "$1: $2"
  }
  records() { sleep 1; "${COMPOSE[@]}" logs --no-color --no-log-prefix processor | grep '"msg":"transaction"' | jq -c .record > generated/mcp-records.jsonl; }
  # rec HOST JQ: some MCP record for HOST passes JQ.
  rec() { jq -es --arg h "$1" "any(.[]; .authority == \$h and .mcp != null and ($2))" generated/mcp-records.jsonl >/dev/null || fail "record for $1: $2"; }
  # once HOST: no method was sent to HOST twice, so the SDK did not retry a blocked one.
  once() {
    jq -es --arg h "$1" '[.[] | select(.authority == $h and .mcp != null) | .mcp.methods[]?] | group_by(.) | all(length == 1)' \
      generated/mcp-records.jsonl >/dev/null || fail "a method was sent to $1 more than once"
  }
  # ping HOST JQ: a JSON-RPC ping POSTed to HOST with no MCP header and no event-stream accept passes JQ.
  ping() {
    local out
    out="$("${COMPOSE[@]}" --profile mcp run --rm -T --no-deps mcp-client ping "$1")"
    echo "$out"
    jq -e "$2" <<<"$out" >/dev/null || fail "ping $1: $2"
  }
  # served HOST: how many MCP requests for HOST the mock server logged.
  served() { "${COMPOSE[@]}" logs --no-color --no-log-prefix mock-anthropic | grep '"msg":"mcp request"' | grep -c "\"host\":\"$1\"" || true; }

  echo "--- MCP, audit: an unapproved server works, and its records say would_deny"
  policies ./policies-mcp.yaml mcp.approved.example.com
  mcp mcp.approved.example.com '.outcome == "ok" and .tools == ["echo"] and (.text | startswith("echo from"))'
  mcp mcp.other.example.com '.outcome == "ok"'
  records
  rec mcp.other.example.com '.would_deny == true and .verdict.mode == "audit" and .verdict.rule == "approvedMcpServers/http-confine" and .verdict.origin == "http/T1" and .mcp.methods == ["tools/call"]'
  rec mcp.approved.example.com '.verdict.rule == "approvedMcpServers/http-servers" and .mcp.methods == ["tools/call"] and .mcp.response_messages == 1'
  # Negative control: no would_deny for the approved server.
  jq -es 'all(.[]; .authority != "mcp.approved.example.com" or .would_deny != true)' generated/mcp-records.jsonl >/dev/null \
    || fail "a would_deny record for the approved server"

  echo "--- MCP, enforce: the unapproved server fails with -32003 at once and is not retried"
  policies ./generated/policies-mcp-enforce.yaml mcp.approved.example.com
  mcp mcp.approved.example.com '.outcome == "ok" and (.text | startswith("echo from"))'
  before=$(served mcp.other.example.com)
  mcp mcp.other.example.com '.outcome == "MCPError" and .code == -32003 and (.message | contains("approvedMcpServers/http-confine")) and .seconds < 10'
  records
  rec mcp.other.example.com '.ended == "denied" and .verdict.action == "deny" and .verdict.mode == "enforce" and .verdict.origin == "http/T1"'
  once mcp.other.example.com
  [ "$(served mcp.other.example.com)" = "$before" ] || fail "a blocked request reached the server"

  echo "--- MCP, the mcp default: a server no rule names"
  policies ./policies-mcp-default.yaml mcp.unlisted.example.com
  mcp mcp.unlisted.example.com '.outcome == "MCPError" and .code == -32003 and (.message | contains("default/mcp"))'
  records
  rec mcp.unlisted.example.com '.ended == "denied" and .verdict.rule == "default/mcp"'

  echo "--- MCP, headers-only capture config: MCP requests still stream, so the deny answers the call"
  printf '{"defaultLevel":"headers"}\n' > generated/capture/.config.json
  mv generated/capture/.config.json generated/capture/config.json
  policies ./generated/policies-mcp-enforce.yaml mcp.approved.example.com
  # Wait for the routes to reach Envoy; the negative control: a GET with no MCP shape is headers-only.
  for _ in $(seq 1 30); do
    "${COMPOSE[@]}" --profile mcp run --rm -T --no-deps mcp-client plain mcp.approved.example.com
    records
    jq -es 'any(.[]; .headers_only == true)' generated/mcp-records.jsonl >/dev/null && break
    sleep 1
  done
  jq -es 'any(.[]; .headers_only == true and .method == "GET" and .mcp == null)' generated/mcp-records.jsonl >/dev/null || fail "the capture config made no route headers-only"
  mcp mcp.approved.example.com '.outcome == "ok" and (.text | startswith("echo from"))'
  mcp mcp.other.example.com '.outcome == "MCPError" and .code == -32003 and (.message | contains("approvedMcpServers/http-confine"))'
  records
  rec mcp.other.example.com '.ended == "denied" and .headers_only != true'
  rec mcp.approved.example.com '.headers_only != true and .mcp.methods == ["tools/call"]'

  echo "--- MCP, headers-only capture config: a JSON-RPC POST without the MCP headers streams under confinement"
  before=$(served mcp.other.example.com)
  ping mcp.other.example.com '.status == 200 and .body.id == 1 and .body.error.code == -32003 and (.body.error.message | contains("approvedMcpServers/http-confine"))'
  records
  rec mcp.other.example.com '.ended == "denied" and .headers_only != true and .mcp.methods == ["ping"]'
  [ "$(served mcp.other.example.com)" = "$before" ] || fail "a blocked ping reached the server"
  policies ./policies-mcp-default.yaml mcp.unlisted.example.com
  ping mcp.unlisted.example.com '.status == 200 and .body.id == 1 and .body.error.code == -32003 and (.body.error.message | contains("default/mcp"))'
  records
  rec mcp.unlisted.example.com '.ended == "denied" and .verdict.rule == "default/mcp" and .headers_only != true and .mcp.methods == ["ping"]'

  echo "--- MCP, negative control: with no MCP confinement on the node, the same POST is headers-only and not MCP"
  IT_VIEW=node.yaml "${COMPOSE[@]}" up -d --no-deps node-controller >/dev/null 2>&1
  for _ in $(seq 1 30); do
    "${COMPOSE[@]}" --profile mcp run --rm -T --no-deps mcp-client ping mcp.unlisted.example.com >/dev/null || true
    records
    jq -es 'any(.[]; .authority == "mcp.unlisted.example.com" and .headers_only == true)' generated/mcp-records.jsonl >/dev/null && break
    sleep 1
  done
  jq -es 'any(.[]; .authority == "mcp.unlisted.example.com" and .method == "POST" and .headers_only == true and .mcp == null and .verdict.rule == "default/other")' \
    generated/mcp-records.jsonl >/dev/null || fail "without confinement the ping still streamed"
  echo "PASS"
  exit 0
fi

if [ "${NETNS:-}" = 1 ]; then
  export IT_VIEW=node-netns.yaml NC_NETNS_UPSTREAM=true NC_TLS_CLUSTER=orig_dst_tls_netns
  export ORIGDST_FILL="10.99.1.2=10.99.0.1:8443,10.99.2.2=10.99.0.1:8443,10.99.3.2=10.99.0.1:8443,10.99.4.2=10.99.0.1:8443,fd99:1::2=[fd99::1]:8443,fd99:2::2=[fd99::1]:8443"
  fail() { echo "FAIL: $*"; exit 1; }
  docker build -q -t "sandbox-gateway/envoy-netns:$IT_TAG" --build-arg "ENVOY_IMAGE=sandbox-gateway/envoy:$IT_TAG" \
    --build-arg "FIXTURES_IMAGE=sandbox-gateway/test-fixtures:$IT_TAG" ../netns >/dev/null

  # runenvoy DOCKER-ARGS: run-envoy.sh as uid 101 with SANDBOX_GATEWAY_NETNS_UPSTREAM=true, Envoy only printing its version.
  # A connector check that always passes, unless the caller sets its own.
  runenvoy() {
    docker run --rm --user 101:101 --cap-drop ALL --security-opt no-new-privileges -e NETNS_CONNECTOR_CHECK=true "$@" -e SANDBOX_GATEWAY_NETNS_UPSTREAM=true \
      -e ENVOY_MAX_HEAP_BYTES=100000000 -e ENVOY_BOOTSTRAP=/b/envoy.yaml -e ENVOY_RENDERED=/tmp/envoy.yaml -v "$PWD/../../deploy/envoy:/b:ro" \
      --entrypoint timeout "sandbox-gateway/envoy:$IT_TAG" 8 sh /b/run-envoy.sh --version
  }
  echo "--- with SANDBOX_GATEWAY_NETNS_UPSTREAM=true, Envoy starts with no capability and no new privileges"
  runenvoy
  if runenvoy -e ENVOY_NETNS_SHIM=/nonexistent.so >generated/netns-noshim.txt 2>&1; then
    fail "Envoy started without the shim"
  fi
  echo "refused without the shim: $(grep -v '^$' generated/netns-noshim.txt | tail -1)"
  # A file that is there but does not load: glibc would ignore the preload and Envoy run without the shim.
  if runenvoy -e ENVOY_NETNS_SHIM=/etc/os-release >generated/netns-badshim.txt 2>&1; then
    fail "Envoy started with a shim that does not load"
  fi
  grep -q 'does not load' generated/netns-badshim.txt || fail "no shim load error: $(cat generated/netns-badshim.txt)"
  echo "refused with a shim that does not load: $(grep -v '^$' generated/netns-badshim.txt | tail -1)"
  echo "--- with no connector serving, Envoy does not start: run-envoy.sh waits for it"
  status=0
  runenvoy -e NETNS_CONNECTOR_CHECK=netns-connector-check >generated/netns-noconnector.txt 2>&1 || status=$?
  cat generated/netns-noconnector.txt
  [ "$status" = 124 ] || fail "run-envoy.sh did not wait for the connector (exit $status)"
  grep -q "waiting for node-agent's netns connector" generated/netns-noconnector.txt || fail "no wait logged"
  ! grep -qi 'envoy.*version' generated/netns-noconnector.txt || fail "Envoy started with no connector"

  "${COMPOSE[@]}" --profile netns up -d node-controller processor origdst envoy-netns
  for _ in $(seq 1 60); do
    "${COMPOSE[@]}" logs --no-color origdst 2>/dev/null | grep -q 'attached: SO_ORIGINAL_DST' && break
    sleep 1
  done
  # ns POD ARGS: netnsecho client in POD's namespace.
  ns() { local p=$1; shift; "${COMPOSE[@]}" exec -T envoy-netns ip netns exec "$p" netnsecho client "$@"; }
  echo "--- the redirect listener serves pod a"
  for _ in $(seq 1 60); do
    ns a -proto l4 -addr 10.99.1.1:18443 -want 10.99.1.2 >/dev/null 2>&1 && break
    sleep 1
  done
  ns a -proto l4 -addr 10.99.1.1:18443 -want 10.99.1.2
  echo "--- the shim names the listener the connection came in on"
  "${COMPOSE[@]}" exec -T envoy-netns cat /tmp/connector.log >generated/netns-connector.log
  grep -Eq '"socket 10\.99\.1\.2:[0-9]+ 18443": ok ' generated/netns-connector.log || fail "no request named listener 18443: $(tail -5 generated/netns-connector.log)"
  ! grep -Eq '"socket [^ "]+": ok ' generated/netns-connector.log || fail "a request without the listener: $(grep -E '"socket [^ "]+": ok ' generated/netns-connector.log | head -3)"
  echo "--- Envoy started only once the connector served (it came up 5 s after)"
  "${COMPOSE[@]}" logs --no-color envoy-netns | grep -E "run-envoy: (waiting for node-agent's netns connector|the netns connector serves)" | tee generated/netns-wait.txt
  grep -q "waiting for node-agent's netns connector" generated/netns-wait.txt || fail "Envoy did not wait for the connector"

  echo "--- Envoy is uid 101 with no capability at all, and runs the shim"
  "${COMPOSE[@]}" exec -T envoy-netns grep -E '^(Name|Uid|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs):' /proc/1/status | tee generated/netns-envoy-status.txt
  grep -Eq '^Name:[[:space:]]+envoy$' generated/netns-envoy-status.txt
  grep -Eq '^Uid:[[:space:]]+101[[:space:]]' generated/netns-envoy-status.txt
  for c in CapEff CapPrm CapBnd CapAmb; do
    grep -Eq "^$c:[[:space:]]+0000000000000000$" generated/netns-envoy-status.txt || fail "Envoy holds $c"
  done
  grep -Eq '^NoNewPrivs:[[:space:]]+1$' generated/netns-envoy-status.txt
  "${COMPOSE[@]}" exec -T envoy-netns grep -q libnetns_shim.so /proc/1/maps || fail "Envoy did not load the shim"

  echo "--- positive control: a connection from the node's namespace shows the node's address"
  "${COMPOSE[@]}" exec -T envoy-netns netnsecho client -proto l4 -addr 10.99.0.1:8443 -want 10.99.0.1

  # both PROTO N FAMILY: pods a and b at once, N connections each, 20 at a time; each sees only its own address.
  both() {
    local proto=$1 n=$2 fam=$3 ga gb wa wb host pa pb bad=0
    if [ "$fam" = 6 ]; then
      ga='[fd99:1::1]:18443' gb='[fd99:2::1]:18443' wa=fd99:1::2 wb=fd99:2::2 host='[fd99::1]:8443'
    else
      ga=10.99.1.1:18443 gb=10.99.2.1:18443 wa=10.99.1.2 wb=10.99.2.2 host=10.99.0.1:8443
    fi
    # TLS: SNI and Host name the mock's leaf, which Envoy checks upstream.
    [ "$proto" = tls ] && host=mock-internal
    ns a -proto "$proto" -addr "$ga" -host "$host" -sni mock-internal -n "$n" -c 20 -want "$wa" >generated/netns-a.json &
    pa=$!
    ns b -proto "$proto" -addr "$gb" -host "$host" -sni mock-internal -n "$n" -c 20 -want "$wb" >generated/netns-b.json &
    pb=$!
    wait "$pa" || bad=1
    wait "$pb" || bad=1
    cat generated/netns-a.json generated/netns-b.json
    [ "$bad" = 0 ] || fail "$proto over IPv$fam: an upstream did not come from its pod's own address"
  }
  for proto in l4 http tls; do
    echo "--- $proto, two pods at once: each upstream comes from its own pod's address"
    both "$proto" 200 4
    both "$proto" 100 6
  done

  echo "--- fail closed: no connection at the connector (pod c) or a dangling link (pod d) gets no upstream"
  for p in c:3 d:4; do
    for proto in l4 http tls; do
      host=10.99.0.1:8443
      [ "$proto" = tls ] && host=mock-internal
      ns "${p%:*}" -proto "$proto" -addr "10.99.${p#*:}.1:18443" -host "$host" -sni mock-internal -n 20 -c 5 -expect fail
    done
  done

  echo "--- the connector restarts (node-agent's pod replaced): new connections fail closed meanwhile, then recover"
  "${COMPOSE[@]}" exec -T envoy-netns sh -c 'for p in /proc/[0-9]*; do [ "$(cat $p/comm 2>/dev/null)" = netnsconnector ] && kill "${p#/proc/}"; done; true'
  sleep 1
  ns a -proto l4 -addr 10.99.1.1:18443 -n 10 -c 5 -expect fail
  "${COMPOSE[@]}" exec -T -d envoy-netns sh -c 'exec netnsconnector -conns /etc/netns/conns -links /run/kubescape-sandbox/netns >>/tmp/connector.log 2>&1'
  for _ in $(seq 1 30); do
    ns a -proto l4 -addr 10.99.1.1:18443 -want 10.99.1.2 >/dev/null 2>&1 && break
    sleep 1
  done
  ns a -proto l4 -addr 10.99.1.1:18443 -n 20 -c 5 -want 10.99.1.2

  # connector ARGS: replaces the connector, with an empty log, and waits until it serves.
  connector() {
    "${COMPOSE[@]}" exec -T envoy-netns sh -c 'for p in /proc/[0-9]*; do [ "$(cat $p/comm 2>/dev/null)" = netnsconnector ] && kill "${p#/proc/}"; done; : >/tmp/connector.log'
    "${COMPOSE[@]}" exec -T -d envoy-netns sh -c "exec netnsconnector -conns /etc/netns/conns -links /run/kubescape-sandbox/netns $* >>/tmp/connector.log 2>&1"
    for _ in $(seq 1 30); do
      "${COMPOSE[@]}" exec -T envoy-netns grep -q 'netnsconnector: serving' /tmp/connector.log && return
      sleep 1
    done
    fail "the connector ($*) did not start"
  }
  # serves: pod a connects through the connector within 30 s.
  serves() {
    for _ in $(seq 1 30); do
      ns a -proto l4 -addr 10.99.1.1:18443 -want 10.99.1.2 >/dev/null 2>&1 && return
      sleep 1
    done
    fail "no connection through the connector"
  }
  echo "--- a connector that takes no listener port (node-agent before it did): asked again without it"
  connector -no-listener
  serves
  ns a -proto l4 -addr 10.99.1.1:18443 -n 20 -c 5 -want 10.99.1.2
  "${COMPOSE[@]}" exec -T envoy-netns cat /tmp/connector.log >generated/netns-connector-old.log
  grep -Eq '"socket 10\.99\.1\.2:[0-9]+ 18443": invalid argument' generated/netns-connector-old.log || fail "no refused listener: $(tail -5 generated/netns-connector-old.log)"
  grep -Eq '"socket 10\.99\.1\.2:[0-9]+": ok ' generated/netns-connector-old.log || fail "not asked again without the listener"
  echo "--- negative control: a connector on another listener port refuses every connection"
  connector -listener 18999
  ns a -proto l4 -addr 10.99.1.1:18443 -n 10 -c 5 -expect fail
  "${COMPOSE[@]}" exec -T envoy-netns grep -Eq '"socket 10\.99\.1\.2:[0-9]+ 18443": operation not permitted' /tmp/connector.log || fail "not refused for its listener"
  connector
  serves

  echo "--- the destination saw only pods a and b, and the node once (the positive control)"
  "${COMPOSE[@]}" exec -T envoy-netns netnsecho stats -addr 10.99.0.1:8443 | tee generated/netns-stats.json
  jq -e '(keys - ["10.99.1.2", "10.99.2.2", "fd99:1::2", "fd99:2::2", "10.99.0.1"]) == [] and .["10.99.0.1"] == 1' generated/netns-stats.json >/dev/null \
    || fail "the destination saw an address that is not pod a's or b's"

  echo "--- negative control: without the shim, Envoy alone gets no upstream"
  "${COMPOSE[@]}" exec -T envoy-netns sh /etc/netns/control.sh envoy.hashable_string noshim | tee generated/netns-control-noshim.json
  jq -es 'map(.ok) == [0, 0] and map(.seen | length) == [0, 0]' generated/netns-control-noshim.json >/dev/null || fail "Envoy reached the destination without the shim"
  echo "--- negative control: envoy.string with pools shared across connections gives one pod the other's connection"
  "${COMPOSE[@]}" exec -T envoy-netns sh /etc/netns/control.sh envoy.string | tee generated/netns-control-string.json
  jq -es 'map(.wrong) | add > 0' generated/netns-control-string.json >/dev/null || fail "envoy.string reused no connection across pods"
  echo "--- and envoy.hashable_string with the same shared pools does not"
  "${COMPOSE[@]}" exec -T envoy-netns sh /etc/netns/control.sh envoy.hashable_string | tee generated/netns-control-hashable.json
  jq -es 'map(.wrong) == [0, 0] and map(.ok) == [200, 200]' generated/netns-control-hashable.json >/dev/null || fail "envoy.hashable_string reused a connection across pods"

  echo "--- Envoy is still up"
  ns b -proto l4 -addr 10.99.2.1:18443 -want 10.99.2.2
  echo "PASS"
  exit 0
fi

"${COMPOSE[@]}" --profile tools build processor-image
"${COMPOSE[@]}" up -d
echo "--- original-destination stand-in"
for _ in $(seq 1 60); do
  "${COMPOSE[@]}" logs --no-color origdst 2>/dev/null | grep -q 'attached: SO_ORIGINAL_DST' && break
  sleep 1
done
"${COMPOSE[@]}" logs --no-color --no-log-prefix origdst | tail -3
"${COMPOSE[@]}" logs --no-color origdst | grep -q 'attached: SO_ORIGINAL_DST'

echo "--- Envoy runs with no capability, effective or ambient"
for _ in $(seq 1 30); do
  "${COMPOSE[@]}" exec -T envoy grep -E '^(Name|CapEff|CapAmb):' /proc/1/status > generated/envoy-status.txt 2>/dev/null \
    && grep -Eq '^Name:[[:space:]]+envoy$' generated/envoy-status.txt && break
  sleep 1
done
cat generated/envoy-status.txt
grep -Eq '^Name:[[:space:]]+envoy$' generated/envoy-status.txt
grep -Eq '^CapEff:[[:space:]]+0000000000000000$' generated/envoy-status.txt
grep -Eq '^CapAmb:[[:space:]]+0000000000000000$' generated/envoy-status.txt

# Helpers for the checks below. Each prints httpget's result line: "<status> <body>".
result() { grep -E '^[0-9]{3} ' | tail -1 || true; }
# The node controller's debug stats: names, ADS counters, listeners.
# Asked from sock-probe, which has no fixed address: the client containers do, and only
# one container can hold an address at a time, so nothing else may run as "client" while
# a held connection is open from it.
ncget() { "${COMPOSE[@]}" run --rm -T --no-deps sock-probe httpget "http://node-controller:9101$1" 2>&1 | result; }
ncstats() { ncget /stats; }
# Envoy stats by filter, over its admin socket.
envoystat() { "${COMPOSE[@]}" run --rm -T --no-deps sock-probe httpget -unix /run/sandbox-gateway/envoy-admin.sock "http://admin/stats?filter=$1" 2>&1 | grep -v Container || true; }
# Waits until the node controller's stats match a pattern, up to 60 seconds.
until_stats() { for _ in $(seq 1 60); do ncstats | grep -Eq "$1" && return 0; sleep 1; done; echo "timed out waiting for: $1"; ncstats; return 1; }
# A raw probe from a client container: rawconn's line, "<outcome> <ms> <bytes>".
raw() { local svc=$1; shift; "${COMPOSE[@]}" run --rm -T --no-deps "$svc" rawconn --addr envoy:18443 "$@" 2>&1 | grep -E '^(serverhello|alert|closed|timeout|starttls|alive|broken)' || true; }
# The last Envoy log line of a kind that matches a pattern, waiting for it: a connection
# is logged when it closes, which can trail the client's exit.
envoylog() { for _ in $(seq 1 20); do "${COMPOSE[@]}" logs --no-color --no-log-prefix envoy | grep "\"kind\":\"$1\"" | grep -E "$2" | tail -1 > "generated/$3" || true; [ -s "generated/$3" ] && break; sleep 1; done; cat "generated/$3"; }
# Milliseconds field of a rawconn line.
ms() { echo "$1" | awk '{print $2}'; }
# L4 connections Envoy has logged from a source address.
l4count() { "${COMPOSE[@]}" logs --no-color --no-log-prefix envoy | grep '"kind":"l4"' | grep -c "\"downstream\":\"$1:" || true; }
# The L4 access log line of the next connection from a source after $2 of them, waiting for it.
l4next() {
  for _ in $(seq 1 20); do [ "$(l4count "$1")" -gt "$2" ] && break; sleep 0.5; done
  "${COMPOSE[@]}" logs --no-color --no-log-prefix envoy | grep '"kind":"l4"' | grep "\"downstream\":\"$1:" | tail -1 > "generated/$3" || true
  cat "generated/$3"; [ "$(l4count "$1")" -gt "$2" ]
}
# Prints the value of one Envoy counter or gauge.
counter() { envoystat "$1" | sed -E 's/^[0-9]{3} //' | grep -E "^$1: " | awk '{print $2}' | tail -1 || true; }
# Checks of what only the module does; with LISTENER_FILTER=stock they are skipped.
module_only() { [ "${LISTENER_FILTER:-module}" = module ] || { echo "skipped: module only"; return 1; }; }
echo "--- run-envoy.sh sets the heap limit from the container's memory limit"
"${COMPOSE[@]}" logs --no-color --no-log-prefix envoy | grep 'run-envoy:' | tail -1 | tee generated/heap.txt
grep -q 'heap limit 858993440 bytes (memory limit 1073741824)' generated/heap.txt

echo "--- envoy version"
"${COMPOSE[@]}" exec -T envoy envoy --version | grep -F "/${ENVOY_VERSION#v}/"

echo "--- streamed call"
"${COMPOSE[@]}" run --rm -T client | tee generated/client.json
grep -q '"stop_reason":"end_turn"' generated/client.json
grep -q '"message_stop":true' generated/client.json

echo "--- processor record"
sleep 1
"${COMPOSE[@]}" logs --no-color --no-log-prefix processor | grep '"msg":"transaction"' | tail -1 | tee generated/record.json
grep -q '"stop_reason":"end_turn"' generated/record.json
grep -Eq '"sse_events":[1-9]' generated/record.json
grep -q '"pod":"it-pod"' generated/record.json

echo "--- no request_position: the processor cannot prove it saw a connection's first request"
grep -q '"protocol":"HTTP/2"' generated/record.json
"${COMPOSE[@]}" run --rm -T client streamcheck --addr envoy:18443 --ca /certs/ca.crt --http1 --repeat 3 >/dev/null
sleep 1
"${COMPOSE[@]}" logs --no-color --no-log-prefix processor | grep '"msg":"transaction"' | tail -3 > generated/http1-records.jsonl
[ "$(grep -c '"protocol":"HTTP/1.1"' generated/http1-records.jsonl)" = 3 ]
if grep -q '"request_position"' generated/record.json generated/http1-records.jsonl; then
  echo "FAIL: a record has a request_position"; exit 1
fi

echo "--- any SNI is decrypted with a leaf minted on demand"
minted_before=$(ncstats | grep -Eo '"Minted":[0-9]+' | grep -Eo '[0-9]+')
"${COMPOSE[@]}" run --rm -T client streamcheck --addr envoy:18443 --ca /certs/ca.crt \
  --host "any-$RANDOM.example.org" --wait 0 | tee generated/any-sni.json
grep -q '"stop_reason":"end_turn"' generated/any-sni.json
grep -q '"leaf_issuer":"Kubescape Sandbox Gateway' generated/any-sni.json
minted_after=$(ncstats | grep -Eo '"Minted":[0-9]+' | grep -Eo '[0-9]+')
echo "minted: $minted_before -> $minted_after"
[ "$minted_after" -gt "$minted_before" ]
# Wait for this request's own line; an earlier TLS line may be logged first.
envoylog access '"sni":"any-' tls-access.json
grep -q '"chain":"tls"' generated/tls-access.json

echo "--- an in-cluster service name is minted when the intermediate's constraints allow it"
# The stand-in intermediate has no name constraints, as a narrowed operator's allows every service but its own.
"${COMPOSE[@]}" run --rm -T client streamcheck --addr envoy:18443 --ca /certs/ca.crt \
  --host "svc-$RANDOM.default.svc.cluster.local" --wait 0 | tee generated/incluster-sni.json
grep -q '"stop_reason":"end_turn"' generated/incluster-sni.json
grep -q '"leaf_issuer":"Kubescape Sandbox Gateway' generated/incluster-sni.json
ncstats | grep -Eo '"RefusedInCluster":[0-9]+' | tee generated/refused-incluster.txt
grep -q '"RefusedInCluster":0' generated/refused-incluster.txt

echo "--- Envoy sends its access log to the node controller, which touches each SNI"
until_stats '"access_log":\{[^}]*"touched":[1-9]'
ncstats | grep -Eo '"access_log":\{[^}]*\}' | tee generated/access-log-stats.txt
grep -q '"dropped":0' generated/access-log-stats.txt

echo "--- refused names fail the handshake at once"
# A name under .invalid and an IP literal as SNI; with the stock inspectors also a ClientHello
# with no SNI (the sni mapper's default). The node controller answers each with a refusal. The
# module gives a ClientHello with no SNI a chain of its own (checked below).
refused=("x.refused.invalid" "203.0.113.7")
[ "${LISTENER_FILTER:-module}" = module ] || refused+=("")
for sni in "${refused[@]}"; do
  out=$(raw client --hello --sni "$sni")
  echo "sni=${sni:-<none>}: $out"
  echo "$out" | grep -Eq '^(alert:[0-9]+|closed) '
  [ "$(ms "$out")" -lt 1500 ]
done
# Negative control: the same probe with a plain name gets a ServerHello.
out=$(raw client --hello --sni "ok-$RANDOM.example.org")
echo "sni=ok: $out"
echo "$out" | grep -q '^serverhello '
ncstats | grep -Eo '"RefusedName":[0-9]+' | tee generated/refused-name.txt
grep -Eq "\"RefusedName\":([${#refused[@]}-9]|[1-9][0-9]+)" generated/refused-name.txt

echo "--- a handshake whose leaf never comes ends at transport_socket_connect_timeout (3s)"
"${COMPOSE[@]}" pause node-controller >/dev/null
out=$(raw client --hello --sni "hung-$RANDOM.example.org")
"${COMPOSE[@]}" unpause node-controller >/dev/null
echo "$out"
echo "$out" | grep -Eq '^(alert:[0-9]+|closed) '
[ "$(ms "$out")" -ge 2500 ]
[ "$(ms "$out")" -lt 8000 ]

echo "--- plain HTTP goes through the HTTP chain to the original destination"
# other-pod's connections were going to the mock's plain HTTP port.
"${COMPOSE[@]}" run --rm -T --no-deps client-other httpget http://envoy:18443/v1/plain-check 2>&1 | result | tee generated/plain.txt
grep -Eq '^[0-9]{3} ' generated/plain.txt
envoylog access '"chain":"http"' http-access.json
grep -q '"upstream_host":"172.30.0.30:8080"' generated/http-access.json
grep -q '"path":"/v1/plain-check"' generated/http-access.json
sleep 1
"${COMPOSE[@]}" logs --no-color --no-log-prefix processor | grep '"msg":"transaction"' | grep -q 'plain-check'

echo "--- bytes that are neither TLS nor HTTP go through the L4 chain"
out=$(raw client --send 'SSH-2.0-integration\r\n')
echo "$out"
envoylog l4 '"downstream":"172.30.0.21' l4-immediate.json
grep -Eq '"chain":"l4(-enforce)?"' generated/l4-immediate.json
grep -q '"upstream_host":"172.30.0.30:443"' generated/l4-immediate.json
echo "--- a client that sends nothing in time goes to L4 after the listener filter timeout"
"${COMPOSE[@]}" logs --no-color --no-log-prefix envoy | grep -c '"kind":"l4"' > generated/l4-count.txt || true
out=$(raw client --delay 1500ms --send 'PING\r\n')
echo "$out"
for _ in $(seq 1 20); do
  n=$("${COMPOSE[@]}" logs --no-color --no-log-prefix envoy | grep -c '"kind":"l4"' || true)
  [ "$n" -gt "$(cat generated/l4-count.txt)" ] && break
  sleep 1
done
[ "$n" -gt "$(cat generated/l4-count.txt)" ]

echo "--- protocol detection: ${LISTENER_FILTER:-module}"
echo "--- CR/LF before an HTTP request line is drained, then the HTTP chain"
if module_only; then
  out=$(raw client-other --send '\r\n\r\nGET /v1/crlf-check HTTP/1.1\r\nHost: mock-anthropic:8080\r\n\r\n')
  echo "$out"
  envoylog access '"path":"/v1/crlf-check"' crlf-access.json
  grep -q '"chain":"http"' generated/crlf-access.json
fi

echo "--- a request line with runs of blanks goes to the HTTP chain, never L4"
if module_only; then
  before=$(l4count 172.30.0.22)
  out=$(raw client-other --send 'GET  /v1/lenient-check  HTTP/1.1\r\nHost: mock-anthropic:8080\r\n\r\n')
  echo "$out"
  envoylog access '"path":"/v1/lenient-check"' lenient-access.json
  grep -q '"chain":"http"' generated/lenient-access.json
  sleep 2
  [ "$(l4count 172.30.0.22)" = "$before" ]
fi

echo "--- an HTTP request line past the module's 8 KiB limit goes to the HTTP chain, never L4"
before=$(l4count 172.30.0.22)
long=$(head -c 9216 /dev/zero | tr '\0' a)
out=$(raw client-other --send "GET /v1/long-$long HTTP/1.1\r\nHost: mock-anthropic:8080\r\n\r\n")
echo "$out" | cut -c1-80
envoylog access '"path":"/v1/long-a' long-access.json >/dev/null
grep -q '"chain":"http"' generated/long-access.json
sleep 2
[ "$(l4count 172.30.0.22)" = "$before" ]

echo "--- a ClientHello padded past a segment and split over records and writes gets its leaf"
out=$(raw client --hello --sni "split-$RANDOM.example.org" --pad 1500 --split 512)
echo "$out"
echo "$out" | grep -q '^serverhello '

echo "--- a mixed-case SNI is lowercased; every spelling gets the same lowercase leaf"
# tlshold sends the SNI as given (Go's HTTP client would lowercase it).
n=$RANDOM
"${COMPOSE[@]}" run --rm -T --no-deps client tlshold --addr envoy:18443 --ca /certs/ca.crt \
  --host "Mixed-$n.Example.ORG" --hold 0s 2>/dev/null | tee generated/mixed.txt
grep -q "^alive .* mixed-$n.example.org$" generated/mixed.txt
envoylog access "\"sni\":\"mixed-$n.example.org\"" mixed-access.json
grep -q '"chain":"tls"' generated/mixed-access.json
"${COMPOSE[@]}" run --rm -T --no-deps client tlshold --addr envoy:18443 --ca /certs/ca.crt \
  --host "mixed-$n.example.org" --hold 0s 2>/dev/null | tee generated/mixed-lower.txt
[ "$(awk '{print $3}' generated/mixed.txt)" = "$(awk '{print $3}' generated/mixed-lower.txt)" ]

echo "--- a TLS record that is not a ClientHello is closed, never sent to L4"
if module_only; then
  before=$(l4count 172.30.0.21)
  out=$(raw client --hex 160301000402000000) # a ServerHello record
  echo "$out"
  echo "$out" | grep -q '^closed .* 0$'
  sleep 2
  [ "$(l4count 172.30.0.21)" = "$before" ]
  envoystat sniff_tls_denied | tee generated/denied-stat.txt
  grep -Eq 'sniff_tls_denied: [1-9]' generated/denied-stat.txt
fi

echo "--- a ClientHello that stalls past the listener filter timeout goes to the TLS chain, not L4"
if module_only; then
  before=$(l4count 172.30.0.21)
  out=$(raw client --hex 1603010200)
  echo "$out"
  echo "$out" | grep -Eq '^(alert:[0-9]+|closed) '
  # Closed by the TLS chain's handshake timeout (3s here) after the listener filter timeout (1s).
  # Two tests, not an && list: set -e ignores a failure on the left of &&.
  [ "$(ms "$out")" -ge 3500 ]
  [ "$(ms "$out")" -lt 8000 ]
  sleep 2
  [ "$(l4count 172.30.0.21)" = "$before" ]
  # The module counts it on the next accepted connection.
  raw client --send 'SSH-2.0-flush\r\n' >/dev/null
  envoystat sniff_tls_timeout | tee generated/tls-timeout-stat.txt
  grep -Eq 'sniff_tls_timeout: [1-9]' generated/tls-timeout-stat.txt
fi

echo "--- a panic in the module closes its own connection; Envoy and the others keep working"
if module_only; then
  "${COMPOSE[@]}" run --rm -T --no-deps client tlshold --addr envoy:18443 --ca /certs/ca.crt --host api.anthropic.com --hold 8s > generated/hold-panic.txt 2>/dev/null &
  hold=$!
  sleep 2
  before=$(l4count 172.30.0.22)
  out=$(raw client-other --send 'SANDBOX-GATEWAY-PANIC\r\n')
  echo "$out"
  echo "$out" | grep -q '^closed .* 0$'
  [ "$(ms "$out")" -lt 900 ]
  wait "$hold" || true
  cat generated/hold-panic.txt
  grep -q '^alive ' generated/hold-panic.txt
  "${COMPOSE[@]}" logs --no-color --no-log-prefix envoy | grep -q 'caught panic: sniff: panic trigger'
  [ "$(l4count 172.30.0.22)" = "$before" ]
  "${COMPOSE[@]}" run --rm -T --no-deps client streamcheck --addr envoy:18443 --ca /certs/ca.crt --wait 0 | tail -1 | grep -q '"stop_reason":"end_turn"'
fi

echo "--- a connection with no recorded destination is not forwarded"
out=$(raw client-noentry --send 'PING\r\n')
echo "$out"
envoylog l4 '"downstream":"172.30.0.24' l4-noentry.json
if grep -q '"upstream_host":"172.30.0.30' generated/l4-noentry.json; then
  echo "FAIL: a connection with no entry in the connection table was forwarded"; exit 1
fi

echo "--- a source that is no pod on the node gets no chain"
if out=$("${COMPOSE[@]}" run --rm -T client-unknown streamcheck --addr envoy:18443 --ca /certs/ca.crt --wait 0 2>&1); then
  echo "FAIL: an unknown source was served"; exit 1
fi
echo "$out" | tail -1
echo "$out" | grep -Eq 'connection reset|EOF'

echo "--- the health listener: three paths, each answered by its own process"
# Prints httpget's result line: "<status> <body>", or "000 <error>" with no HTTP answer.
# --no-deps: a plain "run" would start a service this script stopped on purpose.
health() { "${COMPOSE[@]}" run --rm -T --no-deps "$1" httpget "http://envoy:18444$2" 2>&1 | grep -E '^[0-9]{3} ' | tail -1 || true; }
health client /healthz/envoy | tee generated/health-envoy.txt
grep -q '^200 ok' generated/health-envoy.txt
health client /healthz/processor | tee generated/health-processor.txt
grep -q '^200 .*"evaluator":"available"' generated/health-processor.txt
health client /healthz/certs | tee generated/health-certs.txt
grep -Eq '^200 \{"canDecrypt":true,"decryptValidUntil":"20[0-9T:.Z-]+","rootFingerprint":"[0-9a-f]{64}"\}' generated/health-certs.txt
health client /quitquitquit | tee generated/health-other.txt
grep -q '^404' generated/health-other.txt

echo "--- the health listener refuses a source that is not on the node"
out=$(health client-unknown /healthz/envoy)
echo "$out"
# Go says "server closed idle connection" when the reset comes before it wrote the request.
echo "$out" | grep -Eq '^000 .*(connection reset|EOF|server closed idle connection)'

echo "--- the test evaluator blocks a request for the denied model, with its DenyResponse"
"${COMPOSE[@]}" run --rm -T client streamcheck --addr envoy:18443 --ca /certs/ca.crt \
  --model denied-model --expect-status 403 --wait 0 | tee generated/denied.json
grep -q 'denied by the integration test evaluator' generated/denied.json
sleep 1
"${COMPOSE[@]}" logs --no-color --no-log-prefix processor | grep '"msg":"transaction"' | tail -1 | tee generated/denied-record.json
grep -q '"rule":"it.denied-model"' generated/denied-record.json
grep -q '"ended":"denied"' generated/denied-record.json

echo "--- a gzip body is decoded for Classify: the denied model in it gets the 403"
# encpost CODING: POSTs stdin as it-pod to api.anthropic.com through the gateway with that Content-Encoding; prints the body, then the status.
encpost() { "${COMPOSE[@]}" run --rm -T --no-deps curl -sS --cacert /certs/ca.crt --connect-to api.anthropic.com:443:envoy:18443 \
  -H 'content-type: application/json' -H "content-encoding: $1" --data-binary @- -w '\n%{http_code}\n' https://api.anthropic.com/v1/messages 2>&1; }
lastrecord() { sleep 1; "${COMPOSE[@]}" logs --no-color --no-log-prefix processor | grep '"msg":"transaction"' | grep '"authority":"api.anthropic.com"' | tail -1 | tee "generated/$1"; }
deniedbody='{"model":"denied-model","stream":true,"max_tokens":8,"messages":[]}'
printf '%s' "$deniedbody" | gzip -c | encpost gzip | tee generated/gzip-denied.txt
tail -1 generated/gzip-denied.txt | grep -qx 403
grep -q 'denied by the integration test evaluator' generated/gzip-denied.txt
lastrecord gzip-denied-record.json
grep -q '"rule":"it.denied-model"' generated/gzip-denied-record.json
grep -q '"model":"denied-model"' generated/gzip-denied-record.json
# Negative control: br is not decoded, so the same model is unknown and the test evaluator allows it.
printf '%s' "$deniedbody" | encpost br | tee generated/br-denied.txt
if grep -q 'denied by the integration test evaluator' generated/br-denied.txt; then
  echo "FAIL: a br body was read"; exit 1
fi
lastrecord br-denied-record.json
grep -q '"rule":"it.allow"' generated/br-denied-record.json
if grep -q '"model":"denied-model"' generated/br-denied-record.json; then
  echo "FAIL: a br body's model was read"; exit 1
fi

echo "--- the address the processor sees is the socket's, whatever the client claims"
forged=198.51.100.77
"${COMPOSE[@]}" run --rm -T client streamcheck --addr envoy:18443 --ca /certs/ca.crt --x-forwarded-for "$forged" >/dev/null
# With a PROXY line in front, the bytes are not a TLS ClientHello, so the call must fail.
if "${COMPOSE[@]}" run --rm -T client streamcheck --addr envoy:18443 --ca /certs/ca.crt --wait 0 \
    --proxy-header "PROXY TCP4 $forged 192.0.2.1 4242 443" >/dev/null 2>&1; then
  echo "FAIL: a connection that starts with a PROXY protocol header was served"; exit 1
fi
sleep 1
"${COMPOSE[@]}" logs --no-color --no-log-prefix processor | grep '"msg":"transaction"' > generated/records.jsonl
if grep -F "$forged" generated/records.jsonl; then
  echo "FAIL: the processor saw the address the client claimed"; exit 1
fi

echo "--- a connection that is not in the connection table is refused"
PROCESSOR_MODE=--reject-all "${COMPOSE[@]}" up -d --force-recreate processor
# --no-deps: otherwise compose sees the processor's changed command and recreates it.
"${COMPOSE[@]}" run --rm -T --no-deps client streamcheck --addr envoy:18443 --ca /certs/ca.crt --expect-status 403 --wait 30s
"${COMPOSE[@]}" logs --no-color --no-log-prefix processor | grep '"msg":"transaction"' | tail -1 | tee generated/rejected.json
grep -q '"reject_reason":"no_connection_entry"' generated/rejected.json
"${COMPOSE[@]}" up -d --force-recreate processor

echo "--- the shipped processor image does not start without the kernel tables"
if out=$(docker run --rm "sandbox-gateway/processor:$IT_TAG" 2>&1); then
  echo "FAIL: the processor started with no connection tables"; exit 1
fi
echo "$out" | tail -1
echo "$out" | grep -q 'open the connection tables'

echo "--- a renewed leaf is served without a restart, and decryptValidUntil moves with it"
# A 40 s leaf is renewed within 25 s of any reading (half-life plus a 5 s sweep), so poll up to 30 s.
first=$(grep -Eo '"decryptValidUntil":"[^"]+"' generated/health-certs.txt)
later=$first
for _ in $(seq 1 30); do
  health client /healthz/certs > generated/health-certs-later.txt
  later=$(grep -Eo '"decryptValidUntil":"[^"]+"' generated/health-certs-later.txt || true)
  [ -n "$later" ] && [ "$later" != "$first" ] && break
  sleep 1
done
cat generated/health-certs-later.txt
echo "$first -> $later"
[ -n "$later" ]
[ "$first" != "$later" ]
"${COMPOSE[@]}" run --rm -T --no-deps client streamcheck --addr envoy:18443 --ca /certs/ca.crt --wait 30s | tail -1 | grep -q '"stop_reason":"end_turn"'
ncstats | grep -Eo '"renewed":[0-9]+' | tee generated/renewed.txt
grep -Eq '"renewed":[1-9]' generated/renewed.txt

# After the renewal check: the mode change below restarts the node controller, which mints leaves anew.
# Lines l4upstream logged for a service, as JSON.
upstreamlog() { "${COMPOSE[@]}" logs --no-color --no-log-prefix l4upstream | grep "\"service\":\"$1\"" || true; }
# The lines a service logged after the first $2, once there are $3 more.
upstreamnew() {
  for _ in $(seq 1 20); do [ "$(upstreamlog "$1" | wc -l)" -ge $(( $2 + $3 )) ] && break; sleep 0.5; done
  upstreamlog "$1" | tail -n "+$(( $2 + 1 ))"
}

echo "--- late bytes: a server-first destination waits once, then is learned"
if module_only; then
  n=$(l4count 172.30.0.25)
  first=$(raw client-sf)
  second=$(raw client-sf)
  echo "first: $first"; echo "second: $second"
  echo "$first" | grep -Eq '^closed [0-9]+ [1-9]'
  echo "$second" | grep -Eq '^closed [0-9]+ [1-9]'
  # The first pays the listener filter timeout (1s); the second skips it.
  [ "$(ms "$first")" -ge 900 ]
  [ "$(ms "$second")" -lt 300 ]
  l4next 172.30.0.25 "$((n + 1))" sf-access.json
  grep -q '"chain":"l4-audit"' generated/sf-access.json
  grep -q '"server_first":true' generated/sf-access.json
  envoystat late_bytes_server_first | tee generated/sf-stat.txt
  grep -Eq 'late_bytes_server_first: [1-9]' generated/sf-stat.txt
fi

echo "--- late bytes: a STARTTLS after the server's greeting is not flagged"
if module_only; then
  n=$(l4count 172.30.0.25)
  sf=$(upstreamlog server-first | wc -l)
  out=$(raw client-sf --starttls --sni "starttls.example.org" --pad 200)
  echo "$out"
  echo "$out" | grep -q '^starttls '
  # STARTTLS and the ClientHello after it reached the upstream.
  upstreamnew server-first "$sf" 1 | tail -1 | tee generated/starttls-upstream.json
  grep -Eq '"received":[1-9][0-9]{2,}' generated/starttls-upstream.json
  l4next 172.30.0.25 "$n" starttls-access.json
  grep -q '"server_first":true' generated/starttls-access.json
  grep -q '"late_proto":null' generated/starttls-access.json
fi

echo "--- late bytes: echo passes untouched in audit and in enforce"
if module_only; then
  for src in 26:client-audit:l4-audit 27:client-enforce:l4-enforce; do
    IFS=: read -r ip svc chain <<< "$src"
    n=$(l4count "172.30.0.$ip")
    out=$(raw "$svc" --send 'PING\r\n')
    echo "$svc: $out"
    echo "$out" | grep -q '^closed [0-9]* 6$'
    l4next "172.30.0.$ip" "$n" "echo-$chain.json"
    grep -q "\"chain\":\"$chain\"" "generated/echo-$chain.json"
    grep -q '"late_proto":null' "generated/echo-$chain.json"
  done
fi

late_get='GET /late HTTP/1.1\r\nHost: late.example.org\r\n\r\n'
echo "--- late bytes: audit flags a late ClientHello and a late request line, and lets them through"
if module_only; then
  echoes=$(upstreamlog echo | wc -l)
  n=$(l4count 172.30.0.26)
  out=$(raw client-audit --hello --sni "late.example.org" --pad 1500 --split 512 --delay 1500ms)
  echo "hello: $out"
  echo "$out" | grep -Eq '^closed [0-9]+ [1-9]'
  l4next 172.30.0.26 "$n" late-tls-audit.json
  grep -q '"chain":"l4-audit"' generated/late-tls-audit.json
  grep -q '"late_proto":"tls"' generated/late-tls-audit.json
  out=$(raw client-audit --delay 1500ms --send "$late_get")
  echo "get: $out"
  echo "$out" | grep -Eq '^closed [0-9]+ [1-9]'
  l4next 172.30.0.26 "$((n + 1))" late-http-audit.json
  grep -q '"late_proto":"http"' generated/late-http-audit.json
  upstreamnew echo "$echoes" 2 | tee generated/late-audit-upstream.jsonl
  [ "$(grep -cE '"received":[1-9]' generated/late-audit-upstream.jsonl)" = 2 ]
fi

echo "--- late bytes: enforce resets a late ClientHello and a late request line; the upstream gets 0 bytes"
if module_only; then
  echoes=$(upstreamlog echo | wc -l)
  n=$(l4count 172.30.0.27)
  out=$(raw client-enforce --hello --sni "late.example.org" --pad 1500 --split 512 --delay 1500ms)
  echo "hello: $out"
  echo "$out" | grep -q '^closed [0-9]* 0$'
  l4next 172.30.0.27 "$n" late-tls-enforce.json
  grep -q '"chain":"l4-enforce"' generated/late-tls-enforce.json
  grep -q '"late_proto":"tls"' generated/late-tls-enforce.json
  out=$(raw client-enforce --delay 1500ms --send "$late_get")
  echo "get: $out"
  echo "$out" | grep -q '^closed [0-9]* 0$'
  l4next 172.30.0.27 "$((n + 1))" late-http-enforce.json
  grep -q '"late_proto":"http"' generated/late-http-enforce.json
  # tcp_proxy had connected upstream (the known gap), but no client byte got there.
  upstreamnew echo "$echoes" 2 | tee generated/late-enforce-upstream.jsonl
  [ "$(wc -l < generated/late-enforce-upstream.jsonl)" -ge 2 ]
  if grep -qE '"received":[1-9]' generated/late-enforce-upstream.jsonl; then
    echo "FAIL: a reset connection's bytes reached the upstream"; exit 1
  fi
  envoystat late_bytes_reset | tee generated/reset-stat.txt
  grep -Eq 'late_bytes_reset: [2-9]' generated/reset-stat.txt
fi

echo "--- late bytes: a learned pair, then TLS from an enforced pod: reset once, then the TLS chain"
if module_only; then
  learn=$(raw client-sf-enforce)
  echo "learn: $learn"
  echo "$learn" | grep -Eq '^closed [0-9]+ [1-9]'
  n=$(l4count 172.30.0.28)
  sni="learned-$RANDOM.example.org"
  out=$(raw client-sf-enforce --hello --sni "$sni")
  echo "tls on the learned pair: $out"
  # Reset; the server's greeting may reach the client first.
  echo "$out" | grep -q '^closed '
  l4next 172.30.0.28 "$n" learned-reset.json
  grep -q '"chain":"l4-enforce"' generated/learned-reset.json
  grep -q '"late_proto":"tls"' generated/learned-reset.json
  # The verdict forgot the pair: the next ClientHello is routed by sniff and gets its leaf.
  out=$(raw client-sf-enforce --hello --sni "$sni")
  echo "tls again: $out"
  echo "$out" | grep -q '^serverhello '
fi

echo "--- late bytes: enforce holds undecided bytes for 3 s, then decides"
if module_only; then
  # A four-letter-word-like line with no end is passed on after the hold and echoed back.
  out=$(raw client-enforce --delay 1500ms --send 'ruokok' --timeout 10s)
  echo "ruokok: $out"
  echo "$out" | grep -q '^closed [0-9]* 6$'
  [ "$(ms "$out")" -ge 4000 ]
  [ "$(ms "$out")" -lt 8000 ]
  # A request line cut after its method is HTTP: reset when the hold runs out.
  out=$(raw client-enforce --delay 1500ms --send 'GET /cut' --timeout 10s)
  echo "cut request line: $out"
  echo "$out" | grep -q '^closed [0-9]* 0$'
  [ "$(ms "$out")" -ge 4000 ]
  [ "$(ms "$out")" -lt 8000 ]
  # A method, a pause past the hold, then the rest of the line: still reset; the upstream gets only "GET".
  echoes=$(upstreamlog echo | wc -l)
  n=$(l4count 172.30.0.27)
  out=$(raw client-enforce --delay 1500ms --send 'GET' --then ' / HTTP/1.1\r\nHost: late.example.org\r\n\r\n' --gap 3500ms --timeout 10s)
  echo "method, pause, rest of the line: $out"
  echo "$out" | grep -Eq '^closed [0-9]+ [0-3]$'
  l4next 172.30.0.27 "$n" split-line.json
  grep -q '"late_proto":"http"' generated/split-line.json
  upstreamnew echo "$echoes" 1 | tee generated/split-line-upstream.jsonl
  grep -q '"received":3,' generated/split-line-upstream.jsonl
fi

echo "--- late bytes: 0x16 that is not a TLS record (a MongoDB message) is neither closed nor flagged"
if module_only; then
  n=$(l4count 172.30.0.26)
  out=$(raw client-audit --hex 160100002a000000)
  echo "$out"
  echo "$out" | grep -q '^closed [0-9]* 8$'
  l4next 172.30.0.26 "$n" mongo.json
  grep -q '"late_proto":null' generated/mongo.json
fi

proxy_v1='PROXY TCP4 198.51.100.7 172.30.0.31 4242 6379\r\n'
lenient='GET  /lenient HTTP/1.1\r\nHost: late.example.org\r\n\r\n'
echo "--- late bytes: audit flags a ClientHello behind a PROXY header and a late lenient request line"
if module_only; then
  echoes=$(upstreamlog echo | wc -l)
  n=$(l4count 172.30.0.26)
  # Sent at once: sniff sends a PROXY header to L4, where late_bytes judges what follows.
  out=$(raw client-audit --hello --sni "late.example.org" --prefix "$proxy_v1")
  echo "proxy, then hello: $out"
  echo "$out" | grep -Eq '^closed [0-9]+ [1-9]'
  l4next 172.30.0.26 "$n" proxy-tls-audit.json
  grep -q '"chain":"l4-audit"' generated/proxy-tls-audit.json
  grep -q '"late_proto":"tls"' generated/proxy-tls-audit.json
  out=$(raw client-audit --delay 1500ms --send "$lenient")
  echo "lenient get: $out"
  echo "$out" | grep -Eq '^closed [0-9]+ [1-9]'
  l4next 172.30.0.26 "$((n + 1))" lenient-audit.json
  grep -q '"late_proto":"http"' generated/lenient-audit.json
  upstreamnew echo "$echoes" 2 | tee generated/proxy-audit-upstream.jsonl
  [ "$(grep -cE '"received":[1-9]' generated/proxy-audit-upstream.jsonl)" = 2 ]
fi

echo "--- late bytes: enforce resets a ClientHello behind a PROXY header and a late lenient request line; the upstream gets 0 bytes"
if module_only; then
  echoes=$(upstreamlog echo | wc -l)
  n=$(l4count 172.30.0.27)
  out=$(raw client-enforce --hello --sni "late.example.org" --prefix "$proxy_v1")
  echo "proxy, then hello: $out"
  echo "$out" | grep -q '^closed [0-9]* 0$'
  l4next 172.30.0.27 "$n" proxy-tls-enforce.json
  grep -q '"chain":"l4-enforce"' generated/proxy-tls-enforce.json
  grep -q '"late_proto":"tls"' generated/proxy-tls-enforce.json
  out=$(raw client-enforce --delay 1500ms --send "$lenient")
  echo "lenient get: $out"
  echo "$out" | grep -q '^closed [0-9]* 0$'
  l4next 172.30.0.27 "$((n + 1))" lenient-enforce.json
  grep -q '"late_proto":"http"' generated/lenient-enforce.json
  upstreamnew echo "$echoes" 2 | tee generated/proxy-enforce-upstream.jsonl
  [ "$(wc -l < generated/proxy-enforce-upstream.jsonl)" -ge 2 ]
  if grep -qE '"received":[1-9]' generated/proxy-enforce-upstream.jsonl; then
    echo "FAIL: a reset connection's bytes reached the upstream"; exit 1
  fi
  # A v1 header ended by a bare LF: nginx would read on to the CRLF and take the TLS after it.
  echoes=$(upstreamlog echo | wc -l)
  n=$(l4count 172.30.0.27)
  out=$(raw client-enforce --hello --sni "late.example.org" --prefix 'PROXY UNKNOWN\nx\r\n')
  echo "bare-LF proxy, then hello: $out"
  echo "$out" | grep -q '^closed [0-9]* 0$'
  l4next 172.30.0.27 "$n" proxy-bare-lf.json
  grep -q '"late_proto":"proxy"' generated/proxy-bare-lf.json
  upstreamnew echo "$echoes" 1 | tee generated/proxy-bare-lf-upstream.jsonl
  if grep -qE '"received":[1-9]' generated/proxy-bare-lf-upstream.jsonl; then
    echo "FAIL: a reset connection's bytes reached the upstream"; exit 1
  fi
  # Other bytes behind a PROXY header pass, unflagged, in enforce too.
  n=$(l4count 172.30.0.27)
  out=$(raw client-enforce --send "${proxy_v1}PING\r\n")
  echo "proxy, then ping: $out"
  echo "$out" | grep -Eq '^closed [0-9]+ [1-9]'
  l4next 172.30.0.27 "$n" proxy-ping.json
  grep -q '"late_proto":null' generated/proxy-ping.json
fi

echo "--- late bytes: a panic in the filter closes its own connection; Envoy keeps working"
if module_only; then
  out=$(raw client-audit --delay 1500ms --send 'SANDBOX-GATEWAY-PANIC\r\n')
  echo "$out"
  echo "$out" | grep -q '^closed [0-9]* 0$'
  "${COMPOSE[@]}" logs --no-color --no-log-prefix envoy | grep -q 'caught panic: late_bytes: panic trigger'
  raw client-audit --send 'PING\r\n' | grep -q '^closed [0-9]* 6$'
fi

echo "--- late bytes: a pod moving to enforce is a matcher update; a held connection keeps working"
if module_only; then
  in_place=$(counter listener_manager.listener_in_place_updated)
  "${COMPOSE[@]}" run --rm -T --no-deps client-audit rawconn --addr envoy:18443 --hold 30s > generated/hold-mode.txt 2>&1 &
  hold=$!
  sleep 2
  IT_VIEW=node-flipped.yaml "${COMPOSE[@]}" up -d --no-deps node-controller >/dev/null 2>&1
  for _ in $(seq 1 40); do [ "$(counter listener_manager.listener_in_place_updated)" -gt "$in_place" ] && break; sleep 0.5; done
  echo "in_place_updated: $in_place -> $(counter listener_manager.listener_in_place_updated)"
  [ "$(counter listener_manager.listener_in_place_updated)" -gt "$in_place" ]
  kill -0 "$hold" 2>/dev/null || { cat generated/hold-mode.txt; echo "FAIL: the held connection ended before the update landed"; exit 1; }
  draining=$(counter listener_manager.total_filter_chains_draining)
  echo "filter chains draining: $draining"
  [ "$draining" = 0 ]
  wait "$hold" || true
  cat generated/hold-mode.txt
  grep -q '^alive ' generated/hold-mode.txt
  # The held connection stayed on l4-audit; the pod's next late request lands on l4-enforce and is reset.
  n=$(l4count 172.30.0.26)
  out=$(raw client-audit --delay 1500ms --send "$late_get")
  echo "after the change: $out"
  echo "$out" | grep -q '^closed [0-9]* 0$'
  l4next 172.30.0.26 "$n" late-flipped.json
  grep -q '"chain":"l4-enforce"' generated/late-flipped.json
  grep -q '"late_proto":"http"' generated/late-flipped.json
  "${COMPOSE[@]}" up -d --no-deps node-controller >/dev/null 2>&1
  until_stats '"listeners":\{"acked":"[0-9a-f]+"'
fi

# A module counter's value, 0 when Envoy has not created it yet.
modstat() { local v; v=$(envoystat "$1" | grep -Eo "$1: [0-9]+" | awk '{print $2}' | tail -1); echo "${v:-0}"; }
# curl as it-pod to the mock's TLS address, through the gateway: "<status> <ssl_verify_result>".
curlnosni() { "${COMPOSE[@]}" run --rm -T --no-deps curl -sS -o /dev/null -w '%{http_code} %{ssl_verify_result}\n' \
  --cacert /certs/ca.crt --connect-to 172.30.0.30:443:envoy:18443 -X POST \
  -d '{"model":"nosni","stream":true,"max_tokens":8,"messages":[]}' "$@" https://172.30.0.30/v1/messages 2>&1 | tail -1; }
echo "--- no SNI: the first connection to a destination waits for its chain, later ones do not"
if module_only; then
  callouts=$(modstat sniff_nosni_callout)
  first=$(raw client --hello --sni "" --micros)
  echo "first: $first"
  echo "$first" | grep -q '^serverhello '
  [ "$(modstat sniff_nosni_callout)" = $((callouts + 1)) ]
  raw client --hello --sni "" --micros --count 20 > generated/nosni-later.txt
  [ "$(grep -c '^serverhello ' generated/nosni-later.txt)" = 20 ]
  later=$(awk '{print $2}' generated/nosni-later.txt | sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}')
  echo "first ServerHello after $(ms "$first") us, the next 20: median $later us"
  # Negative control for the cache: the 20 later connections asked nothing.
  [ "$(modstat sniff_nosni_callout)" = $((callouts + 1)) ]
  [ "$later" -lt "$(ms "$first")" ]
  [ "$later" -lt 5000 ]
  envoystat sniff_nosni_callout_ms | grep -Eo 'sniff_nosni_callout_ms: .*' | head -1 || true
  ncstats | grep -Eo '"nosni":\{[^}]*\}' | tee generated/nosni-stats.txt
  grep -q '"Chains":1' generated/nosni-stats.txt
  grep -q '"Added":1' generated/nosni-stats.txt
fi

echo "--- no SNI: curl verifies the leaf's IP SAN, and the request goes to the original destination"
if module_only; then
  out=$(curlnosni)
  echo "$out"
  [ "$out" = "200 0" ]
  envoylog access '"authority":"172.30.0.30"' nosni-access.json
  grep -q '"chain":"nosni-ip-172-30-0-30-p443"' generated/nosni-access.json
  grep -q '"sni":"ip-172-30-0-30-p443.nosni.invalid"' generated/nosni-access.json
  grep -q '"upstream_host":"172.30.0.30:443"' generated/nosni-access.json
  sleep 1
  "${COMPOSE[@]}" logs --no-color --no-log-prefix processor | grep '"msg":"transaction"' | grep '"authority":"172.30.0.30"' | tail -1 | tee generated/nosni-record.json
  grep -q '"no_sni":true' generated/nosni-record.json
  if grep -q '"host_unverified":true' generated/nosni-record.json; then
    echo "FAIL: Host is the destination IP, yet unverified"; exit 1
  fi
fi

echo "--- no SNI: a Host naming another IP fails the upstream certificate check (503)"
if module_only; then
  out=$(curlnosni -H 'Host: 198.51.100.7')
  echo "$out"
  [ "$out" = "503 0" ]
  envoylog access '"authority":"198.51.100.7"' nosni-wrong-ip.json
  grep -q 'CERTIFICATE_VERIFY_FAILED' generated/nosni-wrong-ip.json
  sleep 1
  "${COMPOSE[@]}" logs --no-color --no-log-prefix processor | grep '"msg":"transaction"' | grep '"authority":"198.51.100.7"' | tail -1 | grep -q '"host_unverified":true'
  # A named Host is sent upstream as the SNI and checked: it passes there, and stays
  # unverified for policy, since -nosni-named-host is off.
  out=$(curlnosni -H 'Host: mock-internal')
  echo "named Host: $out"
  [ "$out" = "200 0" ]
  sleep 1
  "${COMPOSE[@]}" logs --no-color --no-log-prefix processor | grep '"msg":"transaction"' | grep '"authority":"mock-internal"' | tail -1 | grep -q '"host_unverified":true'
fi

echo "--- no SNI: SNI traffic to the same destination stays on the TLS chain"
if module_only; then
  n=$RANDOM
  "${COMPOSE[@]}" run --rm -T --no-deps client streamcheck --addr envoy:18443 --ca /certs/ca.crt \
    --host "same-ip-$n.example.org" --wait 0 | tail -1 | grep -q '"stop_reason":"end_turn"'
  envoylog access "\"sni\":\"same-ip-$n.example.org\"" same-ip-access.json
  grep -q '"chain":"tls"' generated/same-ip-access.json
  grep -q '"orig_dst":"172.30.0.30:443"' generated/same-ip-access.json
  # A ClientHello that sends a made-up name itself is closed, never put on that chain.
  denied=$(modstat sniff_tls_denied)
  out=$(raw client --hello --sni "ip-172-30-0-30-p443.nosni.invalid")
  echo "made-up SNI: $out"
  echo "$out" | grep -q '^closed '
  [ "$(modstat sniff_tls_denied)" -gt "$denied" ]
fi

echo "--- no SNI: 20 open connections survive another destination's chain being added"
if module_only; then
  in_place=$(modstat listener_manager.listener_in_place_updated)
  "${COMPOSE[@]}" run --rm -T --no-deps client tlshold --addr envoy:18443 --ca /certs/ca.crt \
    --host 172.30.0.30 --count 20 --hold 8s > generated/hold-nosni.txt 2>/dev/null &
  hold=$!
  sleep 4
  out=$(raw client-nosni-a --hello --sni "")
  echo "new destination 172.30.0.30:8443: $out"
  echo "$out" | grep -q '^serverhello '
  wait "$hold" || true
  sort generated/hold-nosni.txt | uniq -c | head -3
  [ "$(grep -c '^alive .* 172.30.0.30$' generated/hold-nosni.txt)" = 20 ]
  echo "in_place_updated: $in_place -> $(modstat listener_manager.listener_in_place_updated)"
  [ "$(modstat listener_manager.listener_in_place_updated)" -gt "$in_place" ]
  ncstats | grep -Eo '"nosni":\{[^}]*\}' | grep -q '"Chains":2'
fi

echo "--- no SNI: past the chain cap a new destination is closed at once; the others keep working"
if module_only; then
  refused_before=$(modstat sniff_nosni_refused)
  out=$(raw client-nosni-b --hello --sni "")
  echo "third destination: $out"
  echo "$out" | grep -q '^closed '
  [ "$(ms "$out")" -lt 900 ] # the filter closed it, not the listener filter timeout
  [ "$(modstat sniff_nosni_refused)" = $((refused_before + 1)) ]
  ncstats | grep -Eo '"nosni":\{[^}]*\}' | tee generated/nosni-cap.txt
  grep -q '"RefusedOverCap":1' generated/nosni-cap.txt
  grep -q '"Chains":2' generated/nosni-cap.txt
  raw client --hello --sni "" | grep -q '^serverhello '
fi

echo "--- a node controller restart keeps the connections Envoy holds, and adopts its names"
"${COMPOSE[@]}" run --rm -T --no-deps client tlshold --addr envoy:18443 --ca /certs/ca.crt --host api.anthropic.com --hold 15s > generated/hold-restart.txt 2>/dev/null &
hold=$!
sleep 3
"${COMPOSE[@]}" stop node-controller >/dev/null 2>&1
"${COMPOSE[@]}" up -d --no-deps node-controller >/dev/null 2>&1
until_stats '"listeners":\{"acked":"[0-9a-f]+"'
# The names Envoy held come back in initial_resource_versions, with no handshake needed.
until_stats '"Cached":[1-9]'
wait "$hold" || true
cat generated/hold-restart.txt
grep -q '^alive ' generated/hold-restart.txt
"${COMPOSE[@]}" run --rm -T --no-deps client streamcheck --addr envoy:18443 --ca /certs/ca.crt --wait 20s | tail -1 | grep -q '"stop_reason":"end_turn"'

echo "--- one process down fails its own health path and not the other two"
"${COMPOSE[@]}" stop processor >/dev/null 2>&1
health client /healthz/processor | tee generated/health-processor-down.txt
grep -q '^503' generated/health-processor-down.txt
health client /healthz/envoy | grep -q '^200 ok'
health client /healthz/certs | grep -q '^200 '
"${COMPOSE[@]}" start processor >/dev/null 2>&1
"${COMPOSE[@]}" stop node-controller >/dev/null 2>&1
health client /healthz/certs | tee generated/health-certs-down.txt
grep -q '^503' generated/health-certs-down.txt
health client /healthz/envoy | grep -q '^200 ok'
for _ in $(seq 1 20); do health client /healthz/processor | grep -q '^200 ' && break; sleep 1; done
health client /healthz/processor | grep -q '^200 '
# With the node controller down a cached name still works: Envoy holds the leaf.
"${COMPOSE[@]}" run --rm -T --no-deps client streamcheck --addr envoy:18443 --ca /certs/ca.crt --wait 0 | tail -1 | grep -q '"stop_reason":"end_turn"'

echo "--- an Envoy that starts while the node controller is down opens no listener"
"${COMPOSE[@]}" stop envoy >/dev/null 2>&1
# --no-deps, or compose would bring the node controller back with it.
"${COMPOSE[@]}" up -d --no-deps envoy >/dev/null 2>&1
sleep 5
if "${COMPOSE[@]}" ps --status running --services | grep -qx node-controller; then
  echo "FAIL: the node controller is running; this check needs it down"; exit 1
fi
"${COMPOSE[@]}" ps --status running --services | grep -qx envoy
out=$(health client /healthz/envoy)
echo "$out"
echo "$out" | grep -q '^000 ' # no HTTP answer: nothing listens on the health port
"${COMPOSE[@]}" start node-controller >/dev/null 2>&1
for _ in $(seq 1 30); do health client /healthz/envoy | grep -q '^200 ok' && break; sleep 1; done
health client /healthz/envoy | grep -q '^200 ok'
"${COMPOSE[@]}" run --rm -T --no-deps client streamcheck --addr envoy:18443 --ca /certs/ca.crt --wait 30s | tail -1 | grep -q '"stop_reason":"end_turn"'

echo "--- rootFingerprint changes when the intermediate moves to a new root"
fp_before=$(health client /healthz/certs | grep -Eo '"rootFingerprint":"[0-9a-f]{64}"')
"${COMPOSE[@]}" stop node-controller >/dev/null 2>&1
"${COMPOSE[@]}" run --rm -T --no-deps new-root >/dev/null 2>&1
"${COMPOSE[@]}" up -d --no-deps node-controller >/dev/null 2>&1
for _ in $(seq 1 30); do health client /healthz/certs | grep -q '^200 ' && break; sleep 1; done
fp_after=$(health client /healthz/certs | grep -Eo '"rootFingerprint":"[0-9a-f]{64}"')
echo "$fp_before -> $fp_after"
[ -n "$fp_after" ]
[ "$fp_before" != "$fp_after" ]
# Envoy now serves leaves under the new root: a client that trusts only the new one verifies.
"${COMPOSE[@]}" run --rm -T --no-deps client streamcheck --addr envoy:18443 --ca /certs/ca.crt --wait 30s | tail -1 | grep -q '"stop_reason":"end_turn"'

echo "--- past the name cap a new name is refused and counted; cached names keep working"
raw client --hello --sni "cap-%d.example.org" --count 30 > generated/cap.txt
sort generated/cap.txt | awk '{print $1}' | uniq -c
grep -q '^serverhello ' generated/cap.txt
grep -Eq '^(alert:[0-9]+|closed) ' generated/cap.txt
ncstats | tee generated/cap-stats.txt
grep -Eq '"RefusedOverCap":[1-9]' generated/cap-stats.txt
grep -q '"Cached":24' generated/cap-stats.txt
"${COMPOSE[@]}" run --rm -T --no-deps client streamcheck --addr envoy:18443 --ca /certs/ca.crt --wait 0 | tail -1 | grep -q '"stop_reason":"end_turn"'

echo "--- overloaded, Envoy sheds requests and its health listener still answers"
ENVOY_MAX_HEAP_BYTES=1048576 "${COMPOSE[@]}" up -d --force-recreate --no-deps envoy >/dev/null 2>&1
for _ in $(seq 1 30); do health client /healthz/envoy | grep -q '^200 ok' && break; sleep 1; done
health client /healthz/envoy | grep -q '^200 ok'
health client /healthz/processor | grep -q '^200 '
health client /healthz/certs | grep -q '^200 '
envoystat 'stop_accepting_requests.active' | tee generated/overload-gauge.txt
grep -q 'stop_accepting_requests.active: 1' generated/overload-gauge.txt
"${COMPOSE[@]}" run --rm -T --no-deps client streamcheck --addr envoy:18443 --ca /certs/ca.crt \
  --expect-status 503 --wait 10s | tee generated/envoy-shed.json
grep -q 'envoy overloaded' generated/envoy-shed.json
until_stats '"overloaded":true'
"${COMPOSE[@]}" up -d --force-recreate --no-deps envoy >/dev/null 2>&1
for _ in $(seq 1 30); do health client /healthz/envoy | grep -q '^200 ok' && break; sleep 1; done
"${COMPOSE[@]}" run --rm -T --no-deps client streamcheck --addr envoy:18443 --ca /certs/ca.crt --wait 30s | tail -1 | grep -q '"stop_reason":"end_turn"'
# Negative control: with nothing overloaded the status says so.
until_stats '"overloaded":false'

# shed LIMIT REASON OVERLOADED: with the processor at LIMIT=1, a second inference request
# while other-pod's slow stream holds the slot gets Anthropic's 529, the health path stays
# 200, and the node is overloaded only for a node-limit shed. The stub table makes both
# clients one pod.
shed() {
  slow_seen=$("${COMPOSE[@]}" logs --no-color --no-log-prefix mock-anthropic | grep -c '"model":"slow"' || true)
  PROCESSOR_LIMIT="--$1=1" "${COMPOSE[@]}" up -d --force-recreate --no-deps processor >/dev/null 2>&1
  for _ in $(seq 1 30); do health client /healthz/processor | grep -q '^200 ' && break; sleep 1; done
  "${COMPOSE[@]}" run --rm -T --no-deps client-other httpget -timeout 30s -host api.anthropic.com \
    -post '{"model":"slow","stream":true,"max_tokens":8,"messages":[]}' http://envoy:18443/v1/messages > generated/slow.txt 2>&1 &
  slow=$!
  # The slow request must hold the slot first; it reaches the mock once admitted.
  for _ in $(seq 1 20); do "${COMPOSE[@]}" logs --no-color --no-log-prefix mock-anthropic | grep -c '"model":"slow"' | grep -qx "$(( slow_seen + 1 ))" && break; sleep 0.5; done
  "${COMPOSE[@]}" run --rm -T --no-deps client streamcheck --addr envoy:18443 --ca /certs/ca.crt \
    --expect-status 529 --wait 8s | tee generated/shed.json
  grep -q '"status":529,.*overloaded_error' generated/shed.json
  health client /healthz/processor | tee generated/health-processor-shed.txt
  grep -q "^200 .*\"overloaded\":$3" generated/health-processor-shed.txt
  until_stats "\"overloaded\":$3"
  wait "$slow"
  result < generated/slow.txt | grep -q '^200 '
  grep -q 'message_stop' generated/slow.txt # the slow stream finished
  "${COMPOSE[@]}" logs --no-color --no-log-prefix processor | grep '"msg":"transaction"' | grep '"ended":"shed"' | tail -1 | tee generated/shed-record.json
  grep -q "\"shed_reason\":\"$2\"" generated/shed-record.json
  # The slot came back: the next request goes through.
  "${COMPOSE[@]}" run --rm -T --no-deps client streamcheck --addr envoy:18443 --ca /certs/ca.crt --wait 0 | tail -1 | grep -q '"stop_reason":"end_turn"'
}
echo "--- a pod over its own request limit is shed with the provider's overload error; the node is not overloaded"
shed max-pod-requests pod_limit false
echo "--- over the node's request limit requests are shed, and the node is overloaded"
shed max-node-requests node_limit true
"${COMPOSE[@]}" up -d --force-recreate --no-deps processor >/dev/null 2>&1

echo "--- body mode per route: a capture config change is an RDS update, and a live stream survives it"
until_stats '"routes":\{"acked":"[0-9a-f]+"'
# The processor declares it needs only the bodies the policies show; until then every route streams.
until_stats '"processor_bodies":"per-route"'
"${COMPOSE[@]}" run --rm -T --no-deps client streamcheck --addr envoy:18443 --ca /certs/ca.crt --model slow --wait 0 > generated/rds-live.json 2>&1 &
live=$!
sleep 2
modified=$(counter listener_manager.listener_modified)
in_place=$(counter listener_manager.listener_in_place_updated)
rds=$(counter http.egress_tls.rds.egress_tls.update_success)
echo "before: listener_modified=$modified in_place_updated=$in_place rds_update_success=$rds"
# api. is full and api.anthropic.com only headers: the first rule wins. Envoy's domain
# precedence would pick the exact name. A 253-character host needs the bootstrap's RE2 limit.
long="$(printf 'a%.0s' $(seq 1 249)).com"
printf '{"defaultLevel":"headers","rules":[{"hostPrefix":"api.","level":"full"},{"host":"api.anthropic.com","level":"headers"},{"host":"%s","level":"full"}]}\n' "$long" > generated/capture/.config.json
mv generated/capture/.config.json generated/capture/config.json
for _ in $(seq 1 30); do [ "$(counter http.egress_tls.rds.egress_tls.update_success)" -gt "$rds" ] && break; sleep 1; done
# The update must land while the stream is still open.
mid_rds=$(counter http.egress_tls.rds.egress_tls.update_success)
kill -0 "$live" 2>/dev/null || { echo "FAIL: the stream ended before the route update landed"; exit 1; }
echo "mid-stream: rds_update_success=$mid_rds, stream still open"
[ "$mid_rds" -gt "$rds" ]
wait "$live"
cat generated/rds-live.json
grep -q '"stop_reason":"end_turn"' generated/rds-live.json
after_modified=$(counter listener_manager.listener_modified)
after_in_place=$(counter listener_manager.listener_in_place_updated)
after_rds=$(counter http.egress_tls.rds.egress_tls.update_success)
echo "after:  listener_modified=$after_modified in_place_updated=$after_in_place rds_update_success=$after_rds"
[ "$after_rds" -gt "$rds" ] && [ "$after_modified" = "$modified" ] && [ "$after_in_place" = "$in_place" ]
ncstats | grep -Eo '"routes":\{[^}]*\}' | tee generated/routes-stats.txt
if grep -Eq '"rejected":"[0-9a-f]+' generated/routes-stats.txt; then
  echo "FAIL: Envoy rejected the routes"; exit 1
fi

echo "--- a headers-only route sends the processor no body and keeps the client's accept-encoding"
"${COMPOSE[@]}" run --rm -T --no-deps client-other httpget -timeout 10s \
  -post '{"model":"headers-only","stream":true,"max_tokens":8,"messages":[]}' http://envoy:18443/v1/messages 2>&1 | result | tee generated/headers-only.txt
grep -q '^200 ' generated/headers-only.txt
sleep 1
"${COMPOSE[@]}" logs --no-color --no-log-prefix processor | grep '"msg":"transaction"' | grep '"authority":"envoy:18443"' | tail -1 | tee generated/headers-only-record.json
grep -q '"headers_only":true' generated/headers-only-record.json
grep -q '"request_bytes":0' generated/headers-only-record.json
grep -q '"response_chunks":0' generated/headers-only-record.json
"${COMPOSE[@]}" logs --no-color --no-log-prefix mock-anthropic | grep '"model":"headers-only"' | tail -1 | tee generated/headers-only-upstream.json
grep -q '"accept_encoding":"gzip"' generated/headers-only-upstream.json
# Negative control: the first rule streams api.anthropic.com, so its body reaches the
# processor and identity is asked for.
"${COMPOSE[@]}" run --rm -T --no-deps client streamcheck --addr envoy:18443 --ca /certs/ca.crt --model streamed-route --wait 0 | grep -q '"stop_reason":"end_turn"'
sleep 1
"${COMPOSE[@]}" logs --no-color --no-log-prefix processor | grep '"msg":"transaction"' | grep '"authority":"api.anthropic.com"' | tail -1 | tee generated/streamed-record.json
if grep -q '"headers_only":true' generated/streamed-record.json; then
  echo "FAIL: the api. rule comes first and must stream"; exit 1
fi
grep -Eq '"request_bytes":[1-9]' generated/streamed-record.json
grep -Eq '"sse_events":[1-9]' generated/streamed-record.json
"${COMPOSE[@]}" logs --no-color --no-log-prefix mock-anthropic | grep '"model":"streamed-route"' | tail -1 | tee generated/streamed-upstream.json
grep -q '"accept_encoding":"identity"' generated/streamed-upstream.json

echo "--- a headers-only route waits for a slow header answer (ext_proc message_timeout)"
PROCESSOR_DELAY=--fault-delay-request-headers=1s "${COMPOSE[@]}" up -d --force-recreate --no-deps processor >/dev/null 2>&1
for _ in $(seq 1 30); do health client /healthz/processor | grep -q '^200 ' && break; sleep 1; done
"${COMPOSE[@]}" run --rm -T --no-deps client-other httpget -timeout 15s \
  -post '{"model":"slow-headers","stream":true,"max_tokens":8,"messages":[]}' http://envoy:18443/v1/messages 2>&1 | result | tee generated/slow-headers.txt
"${COMPOSE[@]}" up -d --force-recreate --no-deps processor >/dev/null 2>&1
for _ in $(seq 1 30); do health client /healthz/processor | grep -q '^200 ' && break; sleep 1; done
grep -q '^200 ' generated/slow-headers.txt

echo "--- a capped request holds its slot on a headers-only route until its response ends"
# With every route headers-only, the slow request and the probe both run without bodies.
rds=$(counter http.egress_tls.rds.egress_tls.update_success)
printf '{"defaultLevel":"headers"}\n' > generated/capture/.config.json
mv generated/capture/.config.json generated/capture/config.json
for _ in $(seq 1 30); do [ "$(counter http.egress_tls.rds.egress_tls.update_success)" -gt "$rds" ] && break; sleep 1; done
[ "$(counter http.egress_tls.rds.egress_tls.update_success)" -gt "$rds" ]
shed max-node-requests node_limit true
# The slow request's record: no body seen, ended at the end of its response.
"${COMPOSE[@]}" logs --no-color --no-log-prefix processor | grep '"msg":"transaction"' | grep '"downstream":"172.30.0.22' | grep '"status":"200"' | tail -1 | tee generated/headers-only-slow.json
grep -q '"headers_only":true' generated/headers-only-slow.json
grep -q '"ended":"headers_only"' generated/headers-only-slow.json
"${COMPOSE[@]}" up -d --force-recreate --no-deps processor >/dev/null 2>&1
for _ in $(seq 1 30); do health client /healthz/processor | grep -q '^200 ' && break; sleep 1; done

echo "--- negative control: a changed chain cuts a live stream"
"${COMPOSE[@]}" run --rm -T --no-deps client streamcheck --addr envoy:18443 --ca /certs/ca.crt --model slow --wait 0 > generated/chain-live.json 2>&1 &
live=$!
sleep 2
in_place=$(counter listener_manager.listener_in_place_updated)
NC_TLS_CONNECT_TIMEOUT=4s "${COMPOSE[@]}" up -d --no-deps node-controller >/dev/null 2>&1
if wait "$live"; then
  cat generated/chain-live.json
  echo "FAIL: the stream survived a chain change, so the check above proves nothing"; exit 1
fi
cat generated/chain-live.json
for _ in $(seq 1 10); do [ "$(counter listener_manager.listener_in_place_updated)" -gt "$in_place" ] && break; sleep 1; done
echo "in_place_updated: $in_place -> $(counter listener_manager.listener_in_place_updated)"
[ "$(counter listener_manager.listener_in_place_updated)" -gt "$in_place" ]

echo "--- a name with a long stream is not released as idle; an idle name is"
# Sets busy to kept or released for a name streaming 10s, with 5s idle release and NC_ACCESS_LOG_FLUSH set to $1.
busy_name() {
  NC_IDLE_AFTER=5s NC_RENEW_EVERY=1s NC_ACCESS_LOG_FLUSH=$1 "${COMPOSE[@]}" up -d --no-deps node-controller >/dev/null 2>&1
  until_stats '"listeners":\{"acked":"[0-9a-f]+"' >/dev/null
  local n=$RANDOM seen=0 stream
  busy=kept
  raw client --hello --sni "idle-$n.example.org" | grep -q '^serverhello '
  "${COMPOSE[@]}" run --rm -T --no-deps client streamcheck --addr envoy:18443 --ca /certs/ca.crt \
    --host "busy-$n.example.org" --model slow --wait 10s > "generated/busy-$1.json" 2>&1 &
  stream=$!
  while kill -0 "$stream" 2>/dev/null; do
    if ncget /names | grep -q "\"busy-$n.example.org\""; then seen=1; elif [ "$seen" = 1 ]; then busy=released; fi
    sleep 1
  done
  wait "$stream"
  grep -q '"stop_reason":"end_turn"' "generated/busy-$1.json"
  [ "$seen" = 1 ] || { echo "FAIL: the busy name was never cached"; return 1; }
  if ncget /names | grep -q "\"idle-$n.example.org\""; then echo "FAIL: the idle name was not released"; return 1; fi
  echo "access log flushed every $1: the busy name was $busy, the idle one released"
}
busy_name 1s
[ "$busy" = kept ]
echo "--- negative control: with no periodic log the same stream's name is released mid-stream"
busy_name 1h
[ "$busy" = released ]

echo "--- a no-SNI chain with a long stream is not released as idle; an idle one is"
# Sets busy to kept or released for 172.30.0.30:443's chain while a 10s stream runs on it, with 3s idle release and NC_ACCESS_LOG_FLUSH=$1.
nosnichain() { "${COMPOSE[@]}" run --rm -T --no-deps sock-probe httpget -unix /run/sandbox-gateway/envoy-admin.sock "http://admin/config_dump?resource=dynamic_listeners" 2>&1 | grep -c "\"name\": \"nosni-ip-172-30-0-30-p$1\"" || true; }
busy_chain() {
  NC_NOSNI_IDLE=3s NC_NOSNI_CACHE=1s NC_ACCESS_LOG_FLUSH=$1 "${COMPOSE[@]}" up -d --no-deps node-controller >/dev/null 2>&1
  until_stats '"listeners":\{"acked":"[0-9a-f]+"' >/dev/null
  sleep 11 # the sniff filter's confirmations from before the restart (10s) run out
  local seen=0 stream
  busy=kept
  raw client-nosni-a --hello --sni "" | grep -q '^serverhello ' # an idle chain for :8443
  "${COMPOSE[@]}" run --rm -T --no-deps curl -sS -o /dev/null -w '%{http_code}\n' --cacert /certs/ca.crt \
    --connect-to 172.30.0.30:443:envoy:18443 -X POST -d '{"model":"slow","stream":true,"max_tokens":8,"messages":[]}' \
    https://172.30.0.30/v1/messages > "generated/busy-chain-$1.txt" 2>&1 &
  stream=$!
  while kill -0 "$stream" 2>/dev/null; do
    if [ "$(nosnichain 443)" -gt 0 ]; then seen=1; elif [ "$seen" = 1 ]; then busy=released; fi
    sleep 1
  done
  wait "$stream" || true
  cat "generated/busy-chain-$1.txt"
  if [ "$seen" != 1 ]; then
    sleep 2 # Envoy flushes its stdout access log every second
    "${COMPOSE[@]}" logs --no-color --no-log-prefix envoy | tail -8 || true
    "${COMPOSE[@]}" logs --no-color --no-log-prefix processor | grep '"msg":"transaction"' | tail -1 || true
    envoystat 'cluster.orig_dst_tls' | grep -Ev ': 0$|No recorded' | head -30 || true
    ncstats | grep -Eo '"nosni":\{[^}]*\}' || true
    echo "FAIL: the busy chain was never seen"; return 1
  fi
  [ "$(nosnichain 8443)" = 0 ] || { echo "FAIL: the idle chain was not released"; return 1; }
  echo "access log flushed every $1: the busy chain was $busy, the idle one released"
}
if module_only; then
  busy_chain 1s
  [ "$busy" = kept ]
  grep -q '^200$' generated/busy-chain-1s.txt
  echo "--- negative control: with no periodic log the same stream's chain is released mid-stream"
  busy_chain 1h
  [ "$busy" = released ]
fi

# IPv6: the client6* pods are the dual-stack pods' IPv6 addresses, dialling Envoy at [fd30::10].
gw6='[fd30::10]'
raw6() { local svc=$1; shift; raw "$svc" --addr "$gw6:18443" "$@"; }
health6() { "${COMPOSE[@]}" run --rm -T --no-deps "$1" httpget "http://$gw6:18444$2" 2>&1 | grep -E '^[0-9]{3} ' | tail -1 || true; }
# Like envoylog, with fixed strings: IPv6 addresses carry brackets.
envoylog6() { for _ in $(seq 1 20); do "${COMPOSE[@]}" logs --no-color --no-log-prefix envoy | grep -F "\"kind\":\"$1\"" | grep -F "$2" | tail -1 > "generated/$3" || true; [ -s "generated/$3" ] && break; sleep 1; done; cat "generated/$3"; }
l4count6() { "${COMPOSE[@]}" logs --no-color --no-log-prefix envoy | grep '"kind":"l4"' | grep -cF "\"downstream\":\"[$1]:" || true; }
l4next6() {
  for _ in $(seq 1 20); do [ "$(l4count6 "$1")" -gt "$2" ] && break; sleep 0.5; done
  "${COMPOSE[@]}" logs --no-color --no-log-prefix envoy | grep '"kind":"l4"' | grep -F "\"downstream\":\"[$1]:" | tail -1 > "generated/$3" || true
  cat "generated/$3"; [ "$(l4count6 "$1")" -gt "$2" ]
}
record6() { sleep 1; "${COMPOSE[@]}" logs --no-color --no-log-prefix processor | grep '"msg":"transaction"' | grep -F "$1" | tail -1 | tee "generated/$2"; }
# The node controller as the stack starts it; the checks above left it with short idle times.
"${COMPOSE[@]}" up -d --no-deps node-controller >/dev/null 2>&1
until_stats '"listeners":\{"acked":"[0-9a-f]+"'

echo "--- IPv6: both listeners bind [::] with ipv4_compat; IPv4 pods were matched in their plain form"
"${COMPOSE[@]}" run --rm -T --no-deps sock-probe httpget -unix /run/sandbox-gateway/envoy-admin.sock \
  "http://admin/config_dump?resource=dynamic_listeners" > generated/listeners-v6.json 2>&1
[ "$(grep -c '"address": "::",' generated/listeners-v6.json)" -ge 2 ]
[ "$(grep -c '"ipv4_compat": true' generated/listeners-v6.json)" -ge 2 ]
if grep -q '"address": "0.0.0.0"' generated/listeners-v6.json; then echo "FAIL: a listener binds 0.0.0.0"; exit 1; fi
# Every IPv4 check above went through the [::] socket. Envoy logged those pods unmapped, the form the matcher keys.
"${COMPOSE[@]}" logs --no-color --no-log-prefix envoy | grep -c '"downstream":"172\.30\.0\.21:' | grep -qv '^0$'
if "${COMPOSE[@]}" logs --no-color --no-log-prefix envoy | grep -F '"downstream":"[::ffff:'; then
  echo "FAIL: Envoy reported an IPv4 pod in the mapped form"; exit 1
fi

echo "--- IPv6: TLS from an IPv6 pod is decrypted, and Envoy learned its IPv6 original destination (SOL_IPV6)"
"${COMPOSE[@]}" run --rm -T --no-deps client6 streamcheck --addr "$gw6:18443" --ca /certs/ca.crt --wait 30s | tee generated/v6-tls.json
grep -q '"stop_reason":"end_turn"' generated/v6-tls.json
envoylog6 access '"downstream":"[fd30::21]:' v6-tls-access.json
grep -q '"chain":"tls"' generated/v6-tls-access.json
grep -qF '"orig_dst":"[fd30::30]:443"' generated/v6-tls-access.json
record6 '"downstream":"[fd30::21]:' v6-tls-record.json
grep -q '"pod":"it-pod"' generated/v6-tls-record.json

echo "--- IPv6: an IPv6 address that is no pod's gets no chain, on either listener"
if out=$("${COMPOSE[@]}" run --rm -T --no-deps client6-unknown streamcheck --addr "$gw6:18443" --ca /certs/ca.crt --wait 0 2>&1); then
  echo "FAIL: an unknown IPv6 source was served"; exit 1
fi
echo "$out" | tail -1
echo "$out" | grep -Eq 'connection reset|EOF'
health6 client6 /healthz/envoy | tee generated/v6-health.txt
grep -q '^200 ok' generated/v6-health.txt
health6 client6 /healthz/certs | grep -q '^200 '
out=$(health6 client6-unknown /healthz/envoy)
echo "unknown: $out"
# Go says "server closed idle connection" when the reset comes before it wrote the request.
echo "$out" | grep -Eq '^000 .*(connection reset|EOF|server closed idle connection)'

echo "--- IPv6: plain HTTP goes to the IPv6 original destination; a Host naming it verifies, another does not"
"${COMPOSE[@]}" run --rm -T --no-deps client6-other httpget -host '[fd30::30]:8080' "http://$gw6:18443/v1/plain6-check" 2>&1 | result | tee generated/v6-plain.txt
grep -Eq '^[0-9]{3} ' generated/v6-plain.txt
envoylog6 access '"path":"/v1/plain6-check"' v6-plain-access.json
grep -q '"chain":"http"' generated/v6-plain-access.json
grep -qF '"upstream_host":"[fd30::30]:8080"' generated/v6-plain-access.json
grep -qF '"downstream":"[fd30::22]:' generated/v6-plain-access.json
record6 'plain6-check' v6-plain-record.json
grep -qF '"downstream":"[fd30::22]:' generated/v6-plain-record.json
if grep -q '"host_unverified":true' generated/v6-plain-record.json; then echo "FAIL: the IPv6 Host is the destination, yet unverified"; exit 1; fi
# Negative control: a Host naming another IPv6 address.
"${COMPOSE[@]}" run --rm -T --no-deps client6-other httpget -host '[fd30::99]:8080' "http://$gw6:18443/v1/plain6-other" 2>&1 | result
record6 'plain6-other' v6-plain-other.json
grep -q '"host_unverified":true' generated/v6-plain-other.json

echo "--- IPv6: other bytes go through the L4 chain to the IPv6 original destination"
n6=$(l4count6 fd30::26)
out=$(raw6 client6-audit --send 'PING\r\n')
echo "$out"
echo "$out" | grep -q '^closed [0-9]* 6$' # echoed by l4upstream
l4next6 fd30::26 "$n6" v6-l4.json
grep -Eq '"chain":"l4(-audit)?"' generated/v6-l4.json
grep -qF '"upstream_host":"[fd30::31]:6379"' generated/v6-l4.json
# Negative control: an IPv6 pod with no entry in the connection table is not forwarded.
n6=$(l4count6 fd30::24)
out=$(raw6 client6-noentry --send 'PING\r\n')
echo "no entry: $out"
l4next6 fd30::24 "$n6" v6-l4-noentry.json
if grep -qF '"upstream_host":"[fd30::' generated/v6-l4-noentry.json; then
  echo "FAIL: an IPv6 connection with no entry in the connection table was forwarded"; exit 1
fi
# Negative control: a recorded destination that is the listener itself is refused, not looped.
n6=$(l4count6 fd30::27)
out=$(raw6 client6-loop --send 'PING\r\n')
echo "loop: $out"
l4next6 fd30::27 "$n6" v6-l4-loop.json
grep -qF '"orig_dst":"[fd30::10]:18443"' generated/v6-l4-loop.json
if grep -qF '"upstream_host":"[fd30::' generated/v6-l4-loop.json; then
  echo "FAIL: a connection whose destination is the listener was forwarded"; exit 1
fi

# Before the no-SNI check: a node controller restart drops its chains, which would drain.
echo "--- IPv6: a dual-stack pod moving to enforce is a matcher update; its held IPv6 connection keeps working"
if module_only; then
  # Negative control first: in audit, a late request line from the pod's IPv6 address passes, flagged.
  n6=$(l4count6 fd30::26)
  out=$(raw6 client6-audit --delay 1500ms --send "$late_get")
  echo "before: $out"
  echo "$out" | grep -Eq '^closed [0-9]+ [1-9]'
  l4next6 fd30::26 "$n6" v6-late-audit.json
  grep -q '"late_proto":"http"' generated/v6-late-audit.json
  grep -q '"chain":"l4-audit"' generated/v6-late-audit.json
  in_place=$(counter listener_manager.listener_in_place_updated)
  "${COMPOSE[@]}" run --rm -T --no-deps client6-audit rawconn --addr "$gw6:18443" --hold 30s > generated/v6-hold-mode.txt 2>&1 &
  hold=$!
  sleep 2
  IT_VIEW=node-flipped.yaml "${COMPOSE[@]}" up -d --no-deps node-controller >/dev/null 2>&1
  for _ in $(seq 1 40); do [ "$(counter listener_manager.listener_in_place_updated)" -gt "$in_place" ] && break; sleep 0.5; done
  echo "in_place_updated: $in_place -> $(counter listener_manager.listener_in_place_updated)"
  [ "$(counter listener_manager.listener_in_place_updated)" -gt "$in_place" ]
  kill -0 "$hold" 2>/dev/null || { cat generated/v6-hold-mode.txt; echo "FAIL: the held IPv6 connection ended before the update landed"; exit 1; }
  draining=$(counter listener_manager.total_filter_chains_draining)
  echo "filter chains draining: $draining"
  [ "$draining" = 0 ]
  wait "$hold" || true
  cat generated/v6-hold-mode.txt
  grep -q '^alive ' generated/v6-hold-mode.txt
  # Both of the pod's addresses moved: a late request line is now reset, over IPv6 and IPv4.
  n6=$(l4count6 fd30::26)
  out=$(raw6 client6-audit --delay 1500ms --send "$late_get")
  echo "after, IPv6: $out"
  echo "$out" | grep -q '^closed [0-9]* 0$'
  l4next6 fd30::26 "$n6" v6-late-enforce.json
  grep -q '"chain":"l4-enforce"' generated/v6-late-enforce.json
  grep -q '"late_proto":"http"' generated/v6-late-enforce.json
  n=$(l4count 172.30.0.26)
  out=$(raw client-audit --delay 1500ms --send "$late_get")
  echo "after, IPv4: $out"
  echo "$out" | grep -q '^closed [0-9]* 0$'
  l4next 172.30.0.26 "$n" v6-late-enforce-v4.json
  grep -q '"chain":"l4-enforce"' generated/v6-late-enforce-v4.json
  "${COMPOSE[@]}" up -d --no-deps node-controller >/dev/null 2>&1
  until_stats '"listeners":\{"acked":"[0-9a-f]+"'
fi

echo "--- IPv6, no SNI: the destination gets its ip6- chain, a leaf with its IPv6 SAN, and Envoy verifies the upstream's"
if module_only; then
  "${COMPOSE[@]}" run --rm -T --no-deps client6 tlshold --addr "$gw6:18443" --ca /certs/ca.crt \
    --host fd30::30 --host-header '[fd30::30]' --hold 0s 2>/dev/null | tee generated/v6-nosni.txt
  # The mock answers 404 for /held: reached, past Envoy's check of its IPv6 SAN.
  grep -q '^alive 404 .* fd30::30$' generated/v6-nosni.txt
  envoylog6 access '"authority":"[fd30::30]"' v6-nosni-access.json
  grep -q '"chain":"nosni-ip6-fd30--30-p443"' generated/v6-nosni-access.json
  grep -q '"sni":"ip6-fd30--30-p443.nosni.invalid"' generated/v6-nosni-access.json
  grep -qF '"upstream_host":"[fd30::30]:443"' generated/v6-nosni-access.json
  record6 '"authority":"[fd30::30]"' v6-nosni-record.json
  grep -q '"no_sni":true' generated/v6-nosni-record.json
  if grep -q '"host_unverified":true' generated/v6-nosni-record.json; then echo "FAIL: Host is the IPv6 destination, yet unverified"; exit 1; fi
  ncstats | grep -Eo '"nosni":\{[^}]*\}' | grep -q '"Chains":1'
  # Negative control: a Host naming another IPv6 address fails the upstream certificate check.
  "${COMPOSE[@]}" run --rm -T --no-deps client6 tlshold --addr "$gw6:18443" --ca /certs/ca.crt \
    --host fd30::30 --host-header '[fd30::99]' --hold 0s 2>/dev/null | tee generated/v6-nosni-wrong.txt
  grep -q '^alive 503 ' generated/v6-nosni-wrong.txt
  record6 '"authority":"[fd30::99]"' v6-nosni-wrong-record.json
  grep -q '"host_unverified":true' generated/v6-nosni-wrong-record.json
fi

# The failure reports, as the debug page shows them (with no API server there is no status object).
# failures HOST: "<pod> <kind> <count>" for each report entry naming HOST.
# The report itself: the status object shows the same entries.
report() { ncstats | grep -Eo '"failure_report":\{"failures":(\[[^]]*\]|null)' || true; }
failures() { report | grep -Eo "\"pod\":\"[^\"]*\",\"host\":\"$1\",\"kind\":\"[a-z_]*\",\"count\":[0-9]+" | sed -E 's/"pod":"([^"]*)","host":"[^"]*","kind":"([a-z_]*)","count":([0-9]+)/\1 \2 \3/' || true; }
# until_failure HOST WANT: waits up to 20s for HOST's entry to be WANT; Envoy flushes its access log every second.
until_failure() { local out; for _ in $(seq 1 20); do out=$(failures "$1"); [ "$out" = "$2" ] && { echo "$1: $out"; return 0; }; sleep 1; done; echo "FAIL: $1: '$out', want '$2'"; return 1; }
# no_failure HOST: after the log had time to arrive, nothing names HOST.
no_failure() { sleep 3; local out; out=$(failures "$1"); [ -z "$out" ] || { echo "FAIL: $1 counted: $out"; return 1; }; echo "$1: nothing, as it should be"; }
failstat() { ncstats | grep -Eo '"failures":\{[^}]*\}' | grep -Eo "\"$1\":[0-9]+" | grep -Eo '[0-9]+$' || echo 0; }
tlsc() { local svc=$1; shift; "${COMPOSE[@]}" run --rm -T --no-deps "$svc" tlsclient --addr envoy:18443 "$@" 2>&1 | grep -E '^(handshake_failed|closed|response|reset|error)' || true; }

echo "--- failure reports: each failure lands in its bucket, per pod and host"
# A fresh node controller with room for this check's names (the cap check above filled 24).
NC_NAME_CAP=1000 "${COMPOSE[@]}" up -d --no-deps node-controller >/dev/null 2>&1
until_stats '"listeners":\{"acked":"[0-9a-f]+"'
n=$RANDOM
# A pinned client: curl trusts only its own bundle, so it refuses the gateway's leaf with unknown_ca. Twice, so the pair outranks the flood below.
pinned=pinned-$n.example.com
for i in 1 2; do
  if "${COMPOSE[@]}" run --rm -T --no-deps curl -sS -o /dev/null --connect-to "$pinned:443:envoy:18443" "https://$pinned/" 2> generated/pinned.txt; then
    echo "FAIL: curl trusted the gateway's leaf"; exit 1
  fi
done
cat generated/pinned.txt
until_failure "$pinned" "it-pod handshake_failed 2"
# Over TLS 1.3 OpenSSL sends that alert in the clear where Envoy expects a record under the handshake keys,
# so Envoy logs a bad record MAC; over TLS 1.2 the alert is readable as unknown_ca. Both are handshake_failed.
"${COMPOSE[@]}" run --rm -T --no-deps curl -sS -o /dev/null --tls-max 1.2 --connect-to "$pinned:443:envoy:18443" "https://$pinned/" 2>/dev/null && exit 1
until_failure "$pinned" "it-pod handshake_failed 3"
ncstats | grep -Eo '"lastHandshakeFailure":"[^"]*"' | tee generated/pinned-reason.txt
grep -q 'UNKNOWN_CA' generated/pinned-reason.txt
# Negative control: the same client trusting the gateway's CA counts nothing.
trusted=trusted-$n.example.com
"${COMPOSE[@]}" run --rm -T --no-deps curl -sS -o /dev/null -w '%{http_code}\n' --cacert /certs/ca.crt --connect-to "$trusted:443:envoy:18443" "https://$trusted/"
no_failure "$trusted"

# Redis over TLS: the decrypted bytes are not HTTP. Negative control: HTTP over the same chain.
out=$(tlsc client --host "redis-$n.example.com" --send '*1\r\n$4\r\nPING\r\n')
echo "redis: $out"
# Envoy answers 400 and closes at once; the client may read the answer or only the close.
echo "$out" | grep -Eq '^(response HTTP/1.1 400|error EOF)'
envoylog access "\"sni\":\"redis-$n.example.com\"" redis-access.json
grep -q '"flags":"DPE"' generated/redis-access.json
until_failure "redis-$n.example.com" "it-pod not_http_over_tls 1"
out=$(tlsc client --host "http-$n.example.com")
echo "http: $out"
echo "$out" | grep -q '^response HTTP/1.1 '
no_failure "http-$n.example.com"

# A client that cancels a stream mid-response resets a connection that spoke HTTP; Envoy keeps a TLS reason
# for that close, and it is no handshake failure. The pinned client's reason stays the last one.
body='{"model":"slow","stream":true,"max_tokens":8,"messages":[]}'
out=$(tlsc client --host "abort-$n.example.com" --reset \
  --send "POST /v1/messages HTTP/1.1\r\nHost: abort-$n.example.com\r\nContent-Type: application/json\r\nContent-Length: ${#body}\r\n\r\n$body")
echo "abort: $out"
echo "$out" | grep -q '^reset after HTTP/1.1 200'
no_failure "abort-$n.example.com"
ncstats | grep -Eo '"lastHandshakeFailure":"[^"]*"' | grep -q 'UNKNOWN_CA'

# A handshake closed with nothing sent counts only once it repeats for that pod and host. Each entry touches its name.
touched=$(ncstats | grep -Eo '"access_log":\{[^}]*\}' | grep -Eo '"touched":[0-9]+' | grep -Eo '[0-9]+$')
tlsc client --host "closed-$n.example.com" --close | grep -q '^closed$'
no_failure "closed-$n.example.com"
tlsc client --host "closed-$n.example.com" --close | grep -q '^closed$'
until_failure "closed-$n.example.com" "it-pod closed_without_request 2"
now=$(ncstats | grep -Eo '"access_log":\{[^}]*\}' | grep -Eo '"touched":[0-9]+' | grep -Eo '[0-9]+$')
echo "touched: $touched -> $now"
[ "$now" -ge $((touched + 2)) ]

# A name the minter refuses: .invalid is never minted. Negative controls: a look-alike works, and so does an
# in-cluster name, which the stand-in intermediate's constraints allow.
out=$(tlsc client --host "Refused-$n.example.invalid")
echo "refused: $out"
echo "$out" | grep -q '^handshake_failed'
until_failure "refused-$n.example.invalid" "it-pod refused_name 1"
out=$(tlsc client --host "refused-$n.example.com")
echo "look-alike: $out"
echo "$out" | grep -q '^response HTTP/1.1 '
no_failure "refused-$n.example.com"
out=$(tlsc client --host "api-$n.default.svc.cluster.local")
echo "in-cluster: $out"
echo "$out" | grep -q '^response HTTP/1.1 '
no_failure "api-$n.default.svc.cluster.local"

echo "--- failure reports: a flood of unique failures stays within the caps"
heap() { "${COMPOSE[@]}" run --rm -T --no-deps sock-probe httpget http://node-controller:9101/debug/vars 2>/dev/null | grep -Eo '"HeapAlloc":[0-9]+' | grep -Eo '[0-9]+$'; }
before=$(heap)
raw client --hello --sni "flood-$n-%d.example.invalid" --count 10000 | awk '{print $1}' | sort | uniq -c
for _ in $(seq 1 20); do [ "$(failstat failures)" -ge 10000 ] && break; sleep 1; done
ncstats | grep -Eo '"failures":\{[^}]*\}' | tee generated/flood-stats.txt
after=$(heap)
echo "node controller heap: $before -> $after bytes"
[ "$(failstat failures)" -ge 10000 ]
[ "$(failstat kept)" -le 64 ]
[ "$(failstat evicted)" -ge $((10000 - 16)) ]
[ "$(failstat dropped)" -ge $((10000 - 16)) ]
[ "$(report | grep -o '"pod":"it-pod"' | wc -l)" -le 16 ]
[ "$after" -lt $((before + 32 * 1024 * 1024)) ]
# The pinned client's pair has the higher count, so the flood's singles went first.
until_failure "$pinned" "it-pod handshake_failed 3"

echo "--- failure reports: with the node controller down, Envoy's log does not grow its memory"
# A cached name keeps working while the node controller is down; the client refuses its leaf each time.
# Envoy hands each flush to a stream that fails to connect and is dropped (pending_failure_eject).
ejected=$(counter cluster.access_log.upstream_rq_pending_failure_eject); ejected=${ejected:-0}
"${COMPOSE[@]}" stop node-controller >/dev/null 2>&1
mem=$(counter server.memory_allocated)
tlsc client --host "$trusted" --ca none --count 3000 | awk '{print $1}' | sort | uniq -c
sleep 3
now_ejected=$(counter cluster.access_log.upstream_rq_pending_failure_eject); now_mem=$(counter server.memory_allocated)
echo "pending_failure_eject: $ejected -> $now_ejected; Envoy memory_allocated: $mem -> $now_mem"
[ "${now_ejected:-0}" -gt "$ejected" ]
[ "$now_mem" -lt $((mem + 8 * 1024 * 1024)) ]
NC_NAME_CAP=1000 "${COMPOSE[@]}" up -d --no-deps node-controller >/dev/null 2>&1
until_stats '"listeners":\{"acked":"[0-9a-f]+"'
# Back up, the log reaches the new node controller.
tlsc client --host "$trusted" --ca none | grep -q '^handshake_failed'
until_failure "$trusted" "it-pod handshake_failed 1"

echo "--- failure reports: with a bootstrap from before the access_log cluster, Envoy drops log entries instead of buffering them"
# No cluster, no stream: the listener's HTTP-typed entries stop at its 16 KiB buffer and are counted as dropped.
# TCP-typed entries have no such check and would grow Envoy's memory with every connection.
awk '/^  - name: access_log$/ {skip = 1; next} skip && /^  - name: / {skip = 0} skip && /^  # / {next} !skip' generated/envoy.yaml > generated/envoy-nolog.yaml
! grep -q 'name: access_log$' generated/envoy-nolog.yaml
grep -q 'name: node_controller' generated/envoy-nolog.yaml
ENVOY_CONFIG=envoy-nolog.yaml "${COMPOSE[@]}" up -d --no-deps envoy >/dev/null 2>&1
"${COMPOSE[@]}" run --rm -T --no-deps client streamcheck --addr envoy:18443 --ca /certs/ca.crt --wait 60s >/dev/null
skew=skew-$n.example.com
tlsc client --host "$skew" | grep -q '^response ' # minted and cached
# A first round fills the buffers and warms Envoy; the next must not move its memory.
tlsc client --host "$skew" --ca none --count 1000 | awk '{print $1}' | sort | uniq -c
sleep 3
mem=$(counter server.memory_allocated); dropped=$(counter access_logs.grpc_access_log.logs_dropped); dropped=${dropped:-0}
tlsc client --host "$skew" --ca none --count 3000 | awk '{print $1}' | sort | uniq -c
sleep 3
now_mem=$(counter server.memory_allocated); now_dropped=$(counter access_logs.grpc_access_log.logs_dropped)
echo "logs_dropped: $dropped -> $now_dropped; Envoy memory_allocated: $mem -> $now_mem"
[ "${now_dropped:-0}" -ge $((dropped + 2900)) ]
[ "$now_mem" -lt $((mem + 1024 * 1024)) ]
"${COMPOSE[@]}" up -d --no-deps envoy >/dev/null 2>&1
"${COMPOSE[@]}" run --rm -T --no-deps client streamcheck --addr envoy:18443 --ca /certs/ca.crt --wait 60s >/dev/null

echo "--- failure reports: an upstream that wants a client certificate fails its TLS"
NC_TLS_CLUSTER=orig_dst_tls "${COMPOSE[@]}" up -d --no-deps node-controller >/dev/null 2>&1
until_stats '"listeners":\{"acked":"[0-9a-f]+"'
# nosni-pod-a's connections go to the mock's :8443, which wants a client certificate; the gateway sends none.
out=$(tlsc client-nosni-a --host mock-internal)
echo "mtls: $out"
echo "$out" | grep -q '^response HTTP/1.1 503'
until_failure mock-internal "nosni-pod-a upstream_tls_failed 1"
# Negative control: it-pod's go to :443, which does not.
out=$(tlsc client --host mock-internal)
echo "tls: $out"
echo "$out" | grep -q '^response HTTP/1.1 404'
sleep 3
failures mock-internal | tee generated/mtls-control.txt
[ "$(cat generated/mtls-control.txt)" = "nosni-pod-a upstream_tls_failed 1" ]
"${COMPOSE[@]}" up -d --no-deps node-controller >/dev/null 2>&1
until_stats '"listeners":\{"acked":"[0-9a-f]+"'

echo "--- envoy access log"
"${COMPOSE[@]}" logs --no-color --no-log-prefix envoy | grep '"kind":"access"' | tail -1
echo "PASS"
