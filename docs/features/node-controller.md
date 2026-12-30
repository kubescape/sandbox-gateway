---
type: reality
status: active
owner: amirmalka
scope: repo
---

# Node controller

The node controller is the gateway's control process on one node. It serves Envoy its listeners, the routes of its two HTTP chains and, on demand, a leaf certificate for the SNI of every TLS connection, over one delta ADS stream. It holds the node's intermediate CA, downloads the capture config for the processor and writes the node's status. The program is `cmd/node-controller`; the ADS server and the minter are `internal/ads`; the reconcile loop is `internal/controller`; the listeners and routes are built by `internal/xds`; the client of the operator's intermediate signing endpoint is `internal/intermediate`; the capture config download is `internal/captureconfig`; the access log service is `internal/accesslog`; the failure reports are `internal/failures`; the chains for ClientHellos with no SNI are `internal/nosni`.

The plan the node controller was built from is `docs/superpowers/plans/2026-11-24-node-controller.md`.

## What runs where

Envoy's bootstrap (`deploy/envoy/envoy.yaml`) holds the clusters, the ADS config, the stats and memory settings, the overload manager and the admin socket. The listeners, the routes and the leaves come from the node controller.

| Socket | Served by | Used by | For |
|---|---|---|---|
| `/run/kubescape-sandbox/xds.sock` | node controller (gRPC) | Envoy | delta ADS: listeners, routes and leaf certificates on one stream |
| `/run/kubescape-sandbox/gateway.sock` | node controller (HTTP) | Envoy | `GET /healthz/certs` for the health listener |
| `/run/kubescape-sandbox/access-log.sock` | node controller (gRPC) | Envoy | the access log service: the HTTP chains' and the redirect listener's logs |
| `/run/kubescape-sandbox/processor-health.sock` | processor (HTTP) | Envoy | `GET /healthz/processor` for the health listener |
| `/run/kubescape-sandbox/extproc.sock` | processor | Envoy | `ext_proc` |
| `/run/sandbox-gateway/envoy-admin.sock` | Envoy | node controller | server info and overload gauges for the node status |

Envoy's admin interface has no authentication and can stop Envoy. On the host network a loopback port is open to every process on the node, so admin is a unix socket (mode 0660, the node controller is in Envoy's group). Its directory, `/run/sandbox-gateway`, is private to the gateway pod. It is not `/run/kubescape-sandbox`, which node-agent mounts too.

Envoy waits for its first listeners without a timeout (`initial_fetch_timeout: 0s`). An Envoy that starts while the node controller is down serves nothing until the node controller answers; it never comes up looking healthy with no redirect listener.

## Envoy bootstrap

- `ads_config` is `DELTA_GRPC` to the `xds` cluster, and `lds_config` is `ads: {}`. Listeners, routes and secrets share the one stream. With a per-secret `api_config_source` Envoy opened one gRPC stream per secret, capped by the cluster's `max_requests`, and new names hung at 1,023.
- `node.id` and `node.cluster` are set. Without them Envoy 1.40.2 passes `--mode validate` and then aborts on the first handshake.
- A `stats_matcher` excludes `^sds\..*` and `.*on_demand_secret\.ssl\.certificate\..*`. Per-name stats cost about 9 KiB a name and nothing reads them. The certificate time on the health listener comes from the node controller, not from Envoy stats.
- `layered_runtime` raises `re2.max_program_size.error_level` to 2048, and keeps an admin layer. The routes match capture rule hosts with RE2 regexes, and Envoy refuses one over program size 100 by default. Measured on 1.40.2 with `--mode validate`: `api.anthropic.com` as a rule host gives 64, a 253-character host about 530, and the default limit refused it (`RE2 program size of 532 > max program size of 100`). With the layer the same config validates.
- `memory_allocator_manager` releases up to 100 MiB of freed memory a second. tcmalloc keeps freed pages otherwise, so memory freed by released names would stay in the pod's RSS.
- The overload manager watches the heap (`fixed_heap`, read every 250 ms). At 90% of `max_heap_size_bytes` `shrink_heap` gives memory back; at 98% `stop_accepting_requests` answers new requests on the redirect listener with `503 envoy overloaded`. Nothing refuses connections: a refused connection fails the pod's call with no answer at all. See "Overload" below.
- Envoy must be started with `deploy/envoy/run-envoy.sh`, never with `envoy -c` on the file itself. The script reads the container's memory limit from its cgroup (`memory.max`, or v1 `memory.limit_in_bytes`), writes the bootstrap with `max_heap_size_bytes` at 80% of it (`ENVOY_HEAP_PERCENT`, a whole number from 1 to 99) to `/run/sandbox-gateway/envoy.yaml`, and execs Envoy on that, passing its arguments on. The value in the file is a placeholder: with it, a container limit near or under 1 GiB gets Envoy OOM-killed before overload fires, the probes fail and the gate opens. With no memory limit the script refuses to start unless `ENVOY_MAX_HEAP_BYTES` is set; a value at or over the memory limit is refused too. The Envoy container therefore must have a memory limit. The script passes `--disable-hot-restart`. With `SANDBOX_GATEWAY_NETNS_UPSTREAM=true` the script also loads the netns shim (`LD_PRELOAD`, see "Upstream from the pod's network namespace") and refuses to start when the shim is missing or does not load (`netns-connector-check -shim`, run under `LD_PRELOAD` of the shim, must find the shim's `netns_shim_loaded` symbol: glibc ignores a preload it cannot load); before it execs Envoy it waits, checking every second, until `netns-connector-check` (`NETNS_CONNECTOR_CHECK`) says node-agent's connector serves. Any value but `true` or `false` is refused. `internal/xds/bootstrap_test.go` runs the script against fake cgroups.
- Clusters: `orig_dst_tls` (`ORIGINAL_DST`, upstream TLS against the system bundle, `auto_sni` and `auto_san_validation`, HTTP/2 or HTTP/1.1 by ALPN, ECDH curves `X25519MLKEM768`, `X25519`, `P-256` (Envoy's defaults) and `P-384`: over TLS 1.2 BoringSSL refuses a server key on a curve the client did not offer, `BAD_ECC_CERT`, a 503 for every site with a P-384 leaf), `orig_dst_tls_h1` (the same, HTTP/1.1 only, for upgrades; see "Upgrades"), `orig_dst` (`ORIGINAL_DST`, plain, HTTP/1 or HTTP/2 as the downstream spoke, so h2c gRPC keeps its trailers), `orig_dst_tls_netns`, `orig_dst_tls_netns_h1` and `orig_dst_netns` (the same three, opened in the source pod's network namespace; see "Upstream from the pod's network namespace"; all six set TCP keepalive 10 s/5 s/2 probes, so a NAT gateway never forgets an idle pooled connection: AWS's resets the next request after 350 s idle, a 503 `UC`), `xds`, `ext_proc`, `processor_health`, `node_controller`, `access_log` (HTTP/2, its own socket, so a burst of log entries never shares a connection with the ADS stream). There is no dynamic forward proxy: the upstream is always the original destination, never one picked from the `Host` or the SNI.

`internal/xds/bootstrap_test.go` parses and validates the file and checks these settings and that every cluster a chain names exists.

## The redirect listener

`internal/xds` builds the listener `egress` on port 18443 (`-listener-port`). Both listeners bind `[::]` with `ipv4_compat`, so one socket takes IPv4 and IPv6 pods. node-agent sends IPv4 connections to the node's IPv4 address and real IPv6 ones to its IPv6 address, on the same port. Envoy reports an IPv4 client of that socket in its plain form (`a.b.c.d`, measured on 1.40.2: the accepted socket's local address is IPv4, so the remote one is too), which is how the matcher keys pod addresses; an IPv4-mapped pod address is keyed in that form too. On a node whose kernel has no IPv6 (booted with `ipv6.disable=1`) Envoy could not bind `[::]`: the node controller checks at start whether it can open an IPv6 socket and, when the kernel answers `EAFNOSUPPORT` or `EPROTONOSUPPORT`, both listeners bind `0.0.0.0` (logged as `ipv4_only`). Any other error (out of descriptors or memory) is retried five times a second apart and then stops the node controller, so a restart never moves a running Envoy off `[::]` by mistake. An IPv6 sysctl that is off still lets `[::]` bind. Its listener filters are `original_dst`, then Envoy's `tls_inspector` and `http_inspector` (`-listener-filter=stock`, the default). `-listener-filter=module` puts the module's `sniff` filter there instead, with everything else the same (see `docs/features/envoy-modules.md`). It needs the gateway's Envoy image: stock Envoy refuses that listener. The chart switches to that image and `-listener-filter=module` once the image is published. The node controller logs the mode at start. They wait up to 1 s (`-listener-filter-timeout`) for the client's first bytes; with `continue_on_listener_filters_timeout` a client that sends nothing in time goes on to the L4 chain with no bytes lost. With the stock inspectors, server-first protocols pay that wait on every connection; with the module, once per pod and destination (see "Server-first learning" in `docs/features/envoy-modules.md`).

Where the two differ: `sniff` drains CR/LF before an HTTP/1 request line and sends it to the HTTP chain (the stock inspectors send it to L4), and closes a connection whose bytes look like TLS but are not a ClientHello it accepts (the stock inspectors send it to L4, uninspected). A ClientHello that stalls past the timeout goes to the TLS chain with `sniff` (with no requested server name), and to L4 with the stock inspectors. With either, a client that sends nothing for more than the timeout and then a ClientHello goes to L4.

It has three kinds of chain, plus one per no-SNI destination, rendered from `internal/xds/templates/`:

| Chain | Gets | Then |
|---|---|---|
| `tls` (`tls_chain.yaml`) | every TLS ClientHello, whatever its SNI | TLS terminated with a leaf for the SNI, `ext_proc`, TLS to the original destination (`orig_dst_tls`) |
| `http` (`http_chain.yaml`) | an HTTP/1 request line or the HTTP/2 preface, on any port | `ext_proc`, the original destination (`orig_dst`) |
| `l4` (`l4_chain.yaml`) | everything else, and nothing before the timeout | `tcp_proxy` to the original destination (`orig_dst`) |
| `l4-audit`, `l4-enforce` (`l4_chain.yaml`, module only) | the same, for a pod in audit or in enforce mode; they replace `l4` | the module's `late_bytes` filter in that mode, then `tcp_proxy` as above |
| `nosni` (`nosni_chain.yaml`) | with no-SNI chains on, only the bare name `nosni.invalid`, which no connection carries | keeps the `egress_nosni` routes subscribed; see "No SNI" |
| `nosni-<destination>` (`nosni_chain.yaml`) | with the module only: a ClientHello with no SNI to that original destination | TLS terminated with a leaf whose IP SAN is the destination, `ext_proc`, TLS to the original destination (`orig_dst_tls`); see "No SNI" |

A matcher (`filter_chain_matcher`) picks the chain. The first level is the source address: only a pod on this node that an active policy object selects, with or without an `http` section (see "Node view"), reaches a chain; any other source gets none and is reset. Under it, transport protocol `tls` goes to `tls`, unless the requested server name is a no-SNI chain's made-up name (an exact match on the server name), which goes to that chain; otherwise application protocol `'http/1.1'`, `'http/1.0'` or `'h2c'` goes to `http`; anything else to `l4`. With the module, anything else goes to `l4-enforce` for a pod in enforce mode and to `l4-audit` otherwise (see "Node view"). Pod addresses and modes are in the matcher and never in a chain, so pods coming and going, or changing mode, change the matcher in place and drain nothing: the integration test holds an L4 connection open across a mode change. The chains change only with a listener-wide setting, which means a restart, and when a no-SNI chain is added or released. That adds or removes one chain and its matcher entry and leaves every other chain as it was, so Envoy updates the listener in place and drains nothing else.

The TLS chain:

- picks its certificate with `on_demand_secret` and the `sni` mapper, over the ADS stream. A ClientHello with no SNI asks for the mapper's `default_value`, `no-sni.refused.invalid`, which the node controller always refuses, so that handshake fails at once. That is what happens with the stock inspectors, with `-nosni-chain-cap=0`, and to a ClientHello that stalls past the listener filter timeout; otherwise the module gives it a no-SNI chain;
- has `transport_socket_connect_timeout` (5 s, `-tls-connect-timeout`). Envoy has no other bound on a handshake waiting for its leaf: `initial_fetch_timeout` only warns;
- turns off both session-resumption modes, which on-demand secrets need;
- re-originates TLS with `auto_sni`, which takes the name from the `Host`, and sends no SNI for an IP `Host`. The upstream certificate is checked against the same name, or the IP by exact match.

The HTTP chains share one connection manager (`hcm.yaml`):

- `ext_proc` in `FULL_DUPLEX_STREAMED` mode with `failure_mode_allow: false` and `message_timeout: 15s`, passing `source.address`, `destination.address`, `connection.requested_server_name` and `request.protocol`;
- `sandbox.ext_proc_observer`, a second `ext_proc` to the same processor in `observability_mode`, off unless a route turns it on (see "Upgrades"): request headers and both bodies `STREAMED`, `failure_mode_allow: true`, `deferred_close_timeout: 2s`;
- routes over RDS (`rds`, route configuration `egress_tls`, `egress_http` or, on every no-SNI chain, `egress_nosni`, on the same ADS stream, `initial_fetch_timeout: 0s`), so a route change replaces no chain; see "Body mode per route";
- one virtual host for every `Host`; policy runs on the `Host` in the processor;
- `accept-encoding: identity` on the upstream request of a streamed route only, after `ext_proc`, and `alt-svc` removed from responses;
- the remote address from the socket (`use_remote_address`, `skip_xff_append`), and WebSocket upgrades allowed.

The listener never parses PROXY protocol: the pod writes the first bytes of the connection, and the pod's identity is keyed on the remote address.

### The access log

Envoy sends two access logs to the node controller: both HTTP chains' connection manager's (`http_grpc`, log name `egress_http`), one entry per request, and the redirect listener's (`http_grpc`, log name `egress_conn`), one entry per connection when it closes, failed handshakes included. Both go over its gRPC access log service (`access_log` cluster, `-access-log-listen`). A request is logged when it ends, and every minute while it streams (`access_log_options.access_log_flush_interval`, `-access-log-flush-interval`, at least 1ms: Envoy refuses less, so the node controller refuses it at start).

Each entry carries the source, the original destination (the downstream local address), the requested server name (`tls_properties.tls_sni_hostname`, which Envoy fills from the requested server name), the filter chain (custom tag `chain`, `%FILTER_CHAIN_NAME%`), the downstream and upstream TLS failure reasons, the bytes received, the response flags, the response code details and the HTTP version. `internal/accesslog` reads them into an `Entry`. The SNI-less path's synthetic `*.nosni.invalid` names arrive the same way and are touched like any other name.

The listener's log is `http_grpc`, not `tcp_grpc`, on purpose. In 1.40.2 (`access_loggers/common/grpc_access_logger.h`) an HTTP entry goes through `canLogMore()`: once the buffer holds `buffer_size_bytes` and a flush cannot send, the entry is dropped and counted in `access_logs.grpc_access_log.logs_dropped`. A TCP entry skips that check, and a failed flush keeps the buffer, so with the node controller down or restarting, or a bootstrap without the `access_log` cluster (an older chart; Envoy does not refuse the listener for it), TCP entries would grow Envoy's memory with every closed connection. The listener's logger sets `buffer_size_bytes` to 16 KiB and `buffer_flush_interval` to 1s, so each Envoy worker holds at most about 16 KiB of it while the node controller cannot take it. Past that, a stream above its write buffer's high watermark also drops entries. A listener entry has no request: the HTTP-specific fields stay empty, and the HTTP version is the connection's, which the connection manager sets only once decrypted bytes reach it.

Every entry with a server name, a connection's included, calls `Minter.Touch`, so a name in use is not released as idle (see "Minting"). Touch matches any spelling: the module lowercases the requested server name, while Envoy asks for the leaf as the client sent it. `Server.OnEntry` passes every entry to the failure reports (see "Failure reports").

Envoy must never wait on the node controller: a gRPC access log stream that stops reading backs up in Envoy. So the receiver only parses and queues. One worker drains a queue of 4096 entries and touches each name once per batch it drains, so a busy name costs one minter lock per batch, not per request; an entry that finds the queue full is dropped and counted. A message over 1 MiB ends its stream; Envoy opens a new one on its next flush (it flushes at 16 KiB or every second). At most 1024 streams are open at once (Envoy opens one per worker and logger). The counters are on the debug server's `/stats` under `access_log`: `streams` (open now), `messages`, `entries`, `touched`, `dropped`, `queued`.

Why the periodic flush: a connection manager logs a request only when it ends, so without it a stream open for longer than the idle time would never touch its name. `access_log_flush_interval` is the connection manager's (a listener log has no periodic option), checked against the 1.40.2 source (`conn_manager_impl.cc` logs `DownstreamPeriodic` on a timer while the request is incomplete). The stdout log filters out `DownstreamPeriodic`, so it stays one line per request. `flush_access_log_on_new_request` is not set: a request's end entry already touches, and the start entry would double the traffic. A connection held open with no request in flight logs nothing until it closes; its name can be released meanwhile, which only costs a fresh mint on the next handshake (open connections keep their TLS context). The node controller warns at start when `-access-log-flush-interval` is not under half of `-idle-after`.

### Failure reports

`internal/failures` counts the failures it sees in the access log per pod, host and kind. The pod is the entry's source address, matched against the pods of the last synced node view (the controller hands each snapshot over); a failure from no known pod is dropped and counted. The host is the server name in lowercase, so every spelling is one key, as for the minter; or the original destination (`ip:port`) when there is none, on a no-SNI chain, or when the name is over 253 characters.

| Kind | Entry | |
|---|---|---|
| `refused_name` | `egress_conn` on the SNI chain (`tls`) whose server name the minter refuses: never mintable (`ads.Mintable`), or outside the intermediate's name constraints (`Authority.Signable`) | checked first, through the `failures.Refusals` interface. A made-up no-SNI name a client sends itself on the SNI chain is refused; on a no-SNI chain the name is the gateway's own and is not checked |
| `handshake_failed` | `egress_conn` on a TLS chain with a downstream TLS failure reason and no HTTP version | a client that does not trust the gateway's CA sends an alert, such as `TLSV1_ALERT_UNKNOWN_CA` (over TLS 1.3 an OpenSSL client sends it in the clear, and Envoy reports a bad record MAC instead) |
| `not_http_over_tls` | `egress_conn` on a TLS chain with the downstream protocol error flag | Redis, Kafka or Mongo over TLS: the connection manager's codec failed on the decrypted bytes |
| `closed_without_request` | `egress_conn` on a TLS chain with no failure and no HTTP version | the handshake ended and nothing came after it, as a client that checks a pin after the handshake does. Counted only once it repeats for that pod and host |
| `upstream_tls_failed` | `egress_http` (not a periodic entry) whose upstream failure reason or response details carry `TLS_error` | an upstream that wants a client certificate; a plain connect failure carries no `TLS_error` and is not counted |

A TLS chain is `tls` or a no-SNI chain. Each connection counts once: a codec error is counted from the listener's entry, not the connection manager's.

Why `handshake_failed` needs no HTTP version: Envoy copies the transport socket's failure reason into every connection's close (`ConnectionImpl::closeSocket`), and the TLS socket records one for a reset or broken pipe after the handshake too. A connection that served requests and ended with a client reset (an SDK cancelling a stream) carries `Connection reset by peer` as its reason; it spoke HTTP, so it is no handshake failure, and it does not overwrite the last handshake reason.

A first `closed_without_request` waits in a set of its own (at most 256, oldest out first, forgotten after the TTL) and takes no slot until the same pod and host close again, then it is kept with count 2 and its first close as `firstSeen`. So idle pre-connects never push a real failure out of the report.

Bounds: at most 16 (pod, host, kind) pairs per pod (`-failures-per-pod`) and 64 per node, the status list's bound. A new pair past a cap evicts the weakest one, the lowest count and then the oldest, among that pod's pairs or the node's; its count goes to the dropped counter. A pair not seen for an hour (`-failure-ttl`) is forgotten; one seen again after that starts over at 1 with a new `firstSeen`; and the pairs of a pod that left the node go at the next snapshot. So a flood of unique failures churns only single-count pairs, and memory stays flat whatever the traffic. The debug server's `/stats` shows the counters under `failures` (`failures`, `unattributed`, `evicted`, `expired`, `gone`, `dropped`, `kept`, `waiting`, `lastHandshakeFailure`) and the report under `failure_report`.

The node status writer reads the report at most once a minute (`-failure-report-interval`) into `failures` and `failuresDropped`, so a busy node does not turn every 5 s write into a new status. The debug page's `status` shows the report as it is now, like `failure_report`, also with `-view-file`.

### The original destination

Every chain forwards where the pod was connecting to, and nowhere else. Envoy does not know that destination by itself. The redirect rewrites the address at connect time, so there is no NAT entry for the kernel to answer `SO_ORIGINAL_DST` from. The pieces:

1. A `cgroup/getsockopt` BPF program answers `SO_ORIGINAL_DST` for sockets on the listener's port. It looks the socket's peer address and port up in `conns` (an IPv4 peer on the dual-stack socket is already in its mapped form, the key's form) and returns the original destination recorded there. Envoy asks at `SOL_IP` when the connection's local address is IPv4 and at `SOL_IPV6` (`IP6T_SO_ORIGINAL_DST`) when it is IPv6. node-agent answers `SOL_IP` with a `sockaddr_in` for an IPv4 destination only, and `SOL_IPV6` with a `sockaddr_in6`, an IPv4 destination in its mapped form.
2. The listener's first filter is Envoy's stock `original_dst`, which asks that question and restores the address on the connection. It does not hand the connection to another listener.
3. The chains route to the `ORIGINAL_DST` clusters, which connect to the restored address.

A connection with no `conns` entry gets no answer, so nothing is restored. The cluster refuses such a connection and Envoy resets it; it cannot loop back into the listener.

The program has to be loaded by whatever owns `conns`, which is the redirect loader. This repo carries a copy for the integration test only: `test/origdst/`. It follows node-agent at both levels, and fails with `EPERM` an IPv6 destination asked at `SOL_IP`, a connection with no entry (also over an answer the kernel had) and an entry whose destination is the listener's own address and port. Unlike node-agent it does not check that the accepted socket's local address is the gateway's: in the test stack Envoy's IPv4 address is not fixed, so it answers on any address on the listener's port.

### Upstream from the pod's network namespace

With `-netns-upstream` every upstream connection leaves from inside the source pod's network namespace, on every chain and to every destination. The destination sees the pod's IP, not the node's, and the pod's own NetworkPolicies (ingress at the destination, egress at the pod) apply to the traffic the gateway forwards. Envoy holds no capability for it: node-agent's connector, a root container in the node-agent DaemonSet, makes each socket in the pod's namespace, connects it and passes it to Envoy over a unix socket. A shim loaded into Envoy (`LD_PRELOAD`) takes the socket in place of the one Envoy would make. It is off by default: it needs node-agent's connector and the chart's mounts. With it off the listener and routes are byte for byte what they were (`internal/xds/testdata/egress*.golden.json`).

How:

1. Every chain of the redirect listener starts with a `set_filter_state` network filter: object key `envoy.network.upstream_bind_override.network_namespace`, factory `envoy.hashable_string`, value `<-netns-link-dir>/%DOWNSTREAM_REMOTE_ADDRESS% <-listener-port>` (the pod's address and port, a space, and the port of the listener the connection came in on), shared with the upstream connection once. The path is virtual: no file has that name, and the shim intercepts it. `internal/xds` adds the filter after rendering, to every chain the listener has (`tls`, `http`, `l4` or `l4-audit` and `l4-enforce`, the warm `nosni` chain and every `nosni-*` chain), so a new chain template cannot miss it. The health listener has none: its upstreams are the gateway's own sockets.
2. The chains and routes go to `orig_dst_netns`, `orig_dst_tls_netns` and `orig_dst_tls_netns_h1` instead of `orig_dst`, `orig_dst_tls` and `orig_dst_tls_h1` (the `-tls-cluster` default follows; the node controller refuses `-netns-upstream` with a chain pointed at either node cluster, and, without `-netns-upstream`, any cluster flag set to a netns cluster, which with no filter state would quietly connect from the node's namespace). These bootstrap clusters bind `0.0.0.0` and `::` (one per address family) through the `envoy.upstream.local_address_selector.filter_state_override` selector, which reads the filter state and runs Envoy's own namespace switch: open the path, `setns`, `socket`, options, `bind`, `setns` back, and later `connect`. HTTP streams inherit the connection's filter state.
3. The shim (`build/envoy/netns-shim`, loaded by `run-envoy.sh`) turns that switch into one request to the connector. `open(<prefix>/<ip:port> <listener port>)` records the key and returns `/dev/null`; `setns` sends `socket <ip:port> <listener port>`; the connector answers with a socket already connecting to that connection's original destination; `socket()` hands it out; `bind` to the wildcard address with port 0 is a no-op on it; `connect()` to that destination answers `EINPROGRESS`; leaving `setns` returns to the namespace the thread never left. Every other call goes to glibc unchanged.
4. The connection pools are per downstream connection (`connection_pool_per_downstream_connection`), and `envoy.hashable_string` keys any shared pool on the namespace. With `envoy.string` instead, an HTTP pool hands one pod's idle upstream connection to the next pod's request, which then leaves with the first pod's identity; the netns integration job reproduces that as its negative control. Per-downstream pools also tie an upstream connection's life to its pod's connection, so a policy change is not outlived by a pooled connection.
5. TCP keepalive (10 s, 5 s, 2 probes) on these clusters closes an upstream connection stuck in a deleted pod's namespace in about 20 s; the open connection otherwise pins the namespace.

**The connector protocol.** A unix stream socket, `/run/kubescape-sandbox-connector/connector.sock` by default (`NETNS_SHIM_CONNECTOR`), in a root-owned directory the gateway mounts read-only. One request per connection: `socket <addr> <listener>\n`, with `<addr>` as Envoy prints `%DOWNSTREAM_REMOTE_ADDRESS%` (`a.b.c.d:port` or `[v6]:port`) and `<listener>` the gateway listener port the pod connected to, this Envoy's `-listener-port` (or the port `-ports-file` gives). During a blue/green handoff one pod address and port can hold a connection to each gateway pod's listener, so node-agent's `conns` map keys them apart by listener; without it the connector looks on both listeners and refuses (`EPERM`) when both have one. The shim always sends the listener port. It does not ask again after a refusal. Thus it needs a node-agent connector that accepts the listener port. The first node-agent release with the connector accepts it (kubescape/node-agent#1392). `err 22` (`EINVAL`) means only that the connector did not understand the request. A failed upstream connect is `EPERM` (denied) or `EHOSTUNREACH` (other failures). The answer is `ok <dst>\n` with one descriptor (`SCM_RIGHTS`): a non-blocking TCP socket of `<dst>`'s family, made in the pod's namespace, whose connect to `<dst>` has started. Or it is `err <errno>\n`. Both sides give up after 2 s. `check\n` answers `ok\n` when the connector would serve this peer (its guard attached and pinned), else `err <errno>\n`; `netns-connector-check` (`build/envoy/netns-shim/netns_check.c`, in the Envoy image at `/usr/local/bin`) sends it. The connector serves only a live redirected connection in node-agent's `conns` map, only to its original destination, and only to the gateway's Envoy; how it checks that is in node-agent's documentation.

**Fails closed.** A refused request, a connector that does not answer or is not there, or an answer that does not parse fails `setns`, which Envoy turns into a failed connection: an L4 connection is reset, an HTTP or TLS request gets a 503. Envoy never falls back to the node's namespace: it has no capability to enter another namespace, and without the shim it cannot open the virtual path. When Envoy asks for a socket of another family than the connector's, the shim hands it a socket bound to `lo`, whose connect fails (a failed `socket()` would crash Envoy 1.40.2). `connect()` to any other destination than the connector's fails with `EPERM`; `bind` to any other address with `EINVAL`. Envoy does use the node's namespace when the filter state is absent, which is why every chain must set it: `internal/xds/netns_test.go` walks every chain the generator builds, in each listener shape, and fails on one without it.

**Not a boundary.** The shim only routes calls; a compromised Envoy can skip it and talk to the connector itself, which gives it nothing the connector's own checks do not allow. The socket stays in the connector's cgroup, so node-agent attaches the gateway's outbound limit and a guard there: Envoy cannot reconnect, bind to an address, listen on or set the risky options of a socket it was given.

**Rollout.** Turning netns upstream on rolls node-agent (with the connector) and the gateway together. A new gateway pod's Envoy does not start until its node's connector serves (`run-envoy.sh` waits on `netns-connector-check`), so the pod is not ready and the surge rollout keeps the previous gateway serving until then; nothing is ever served by a netns Envoy without a connector. Once running, a connector restart (node-agent's pod replaced) fails closed the netns connections opened meanwhile, never from the node's address; established ones keep their sockets, and node-agent keeps counting the gateway up for a 2-minute grace, so nothing goes direct. An older gateway that ran Envoy with `SYS_ADMIN` stays counted as down by a node-agent that checks for escape capabilities.

**What the chart needs,** with `-netns-upstream`:
- the gateway's Envoy image (`build/envoy/Dockerfile`), which carries the shim at `/usr/local/lib/sandbox-gateway/libnetns_shim.so` and `netns-connector-check`, and `SANDBOX_GATEWAY_NETNS_UPSTREAM=true` on the Envoy container: `run-envoy.sh` then sets `LD_PRELOAD`, `NETNS_SHIM_CONNECTOR` and `NETNS_SHIM_PREFIX` (the node controller's `-netns-link-dir`) and refuses to start when the shim is missing. Envoy runs as uid 101 with `capabilities: {drop: [ALL]}` and `allowPrivilegeEscalation: false`, the same as without netns upstream;
- the connector's socket directory (`/run/kubescape-sandbox-connector`) from the host, read-only;
- node-agent's connector container, and node-agent's link directory (it no longer has to reach the gateway);
- Envoy started with `run-envoy.sh`, which passes `--disable-hot-restart`: on the host network a second Envoy's hot-restart socket (cilium-envoy's) would clash;
- on Cilium, a pod with an egress policy also needs `toEntities: host` on the gateway's port, since its redirected connection now meets its own policy.

## No SNI: a chain per destination

A ClientHello with no SNI (a client that dials an IP literal) gives Envoy's on-demand certificate no name to pick a leaf by. With `-listener-filter=module`, the `sniff` filter gives such a connection a chain of its own, keyed on its original destination. The node controller side is `internal/nosni`; the filter side is in `docs/features/envoy-modules.md`.

1. The filter names the connection after its original destination: `ip-a-b-c-d-pPORT.nosni.invalid`, or `ip6-<RFC 5952 address, ':' as '-'>-pPORT.nosni.invalid`. An IPv4-mapped address takes the IPv4 form, so an IPv4 destination has one chain whichever form it arrives in. The leaf's IP SAN is the destination's 4 or 16 bytes. Both sides make the same names: `modules/wire/testdata/nosni-names.txt` holds vectors that both test suites read.
2. If the filter confirmed that destination's chain in the last 10 s (`-nosni-cache`), it sets the name and the connection goes on. If the cap refused this pod that destination in the last 2 s, it closes the socket at once. Otherwise it holds the socket and posts `{"destination":"ip:port","source":"<pod ip>","timeout_ms":<n>}` to `POST /v1/nosni-chains` on the node controller: cluster `node_controller`, the gateway socket. The filter's budget is 3/4 of the listener filter timeout (750 ms) counted from accept, not from the ClientHello, so a hello that came late gets what is left; with nothing left it closes the socket. That keeps the filter's decision ahead of Envoy's timeout, which would send the connection on unnamed.
3. The node controller adds the destination's chain, sets the listeners, and answers 200 with `{"serverName":...}` once Envoy has ACKed a listener version that holds it. It answers 429 at the cap, the pod's quota or the mint rate limit, 400 for a bad body, and 503 when Envoy did not accept the chain in time. Its own deadline is 9/10 of the filter's budget, the smaller of the configured one and `timeout_ms`, so it never answers after the filter gave up. The wait for the ACK within that is the budget less min(250 ms, a third of it), 500 ms by default.
4. On a 200 that names the same server name, the filter sets the name and continues, and the held socket matches the new chain. On anything else, or no answer in time, the filter closes the socket and counts `sniff_nosni_refused`; a held socket that ends before the answer counts there too, on the next accept.

**The chain.** It is rendered from `nosni_chain.yaml` and named `nosni-` plus the first label of the made-up name. The matcher picks it by the made-up name. Its certificate is on demand with the `static_name` mapper, from a secret named after the made-up name. The minter mints that secret with an IP SAN for the destination and no DNS SAN, so a client that dialed the IP verifies it.

Its connection manager is the TLS chain's, but with stat prefix and route configuration `egress_nosni`. That route configuration is built only with no-SNI chains on (otherwise nothing names it, and a reconnect would never count it as held). It has the same routes as `egress_tls`, but it always goes to `orig_dst_tls`, even when `-tls-cluster` points the TLS chain at a mock: the upstream certificate check is part of the host rule. Envoy re-originates TLS with `auto_sni`:
- an IP `Host` sends no SNI, and the certificate is checked against the IP by exact match, so a `Host` that names another IP fails with 503;
- a named `Host` is sent as the SNI, and the certificate is checked against it.

**The warm chain.** With no-SNI chains on, the listener always has one more chain, `nosni`, which the matcher reaches only by the bare suffix `nosni.invalid`. The filter never makes that name and closes a ClientHello that sends it, and the minter refuses its secret. It is there so that Envoy is subscribed to `egress_nosni` from the start. Without it, the first real chain is also the first to name `egress_nosni`: Envoy ACKs that listener, then warms it until the routes arrive, and the held connection goes on to the old chains and fails its handshake. The integration test caught exactly that on the first connection. With the routes already held, Envoy applies a new chain in place, before it ACKs.

The processor's host rule for these connections (Host must be the destination IP, unless `-nosni-named-host`) is in `docs/features/processor.md`.

**Rules.**
- **Cap and per-pod quota.** At most 64 destinations (`-nosni-chain-cap`). Past it a new destination is refused with 429 and counted in `RefusedOverCap`, and the filter closes the connection at once. Existing chains keep working. One pod address may add at most a quarter of the cap, at least 1 (`-nosni-chains-per-source`, 16 by default), so one pod cannot fill the cap for the others; past it, 429 and `RefusedQuota`. A chain counts against the pod that added it, until it is released; another pod using it costs nothing. After a 429 the filter closes that pod's connections to that destination for 2 s without asking, so traffic over the cap does not call out on every connection; other pods still ask. `-nosni-chain-cap=0` turns the path off: the filter gets no callout settings, and such a handshake fails as it does with the stock inspectors.
- **Mint rate limit.** A new destination takes a token from the node's mint bucket (`-mint-rate`). It waits for one at most until the callout would give up, then is refused with 429. Its leaf then takes no token and no slot under `-name-cap`: no-SNI leaves are cached and counted in `Cached`, but the SNI cap counts only SNI names. The leaf is still cached, renewed and released like any other.
- **Coalesced pushes.** Every push re-sends the whole listener. New destinations asked for within 10 ms go in one push, and those asked for while a push waits for Envoy's ACK go in the next. Concurrent asks for one destination share its push and its token.
- **Idle release.** A chain not asked for in 10 minutes (`-nosni-idle-after`) is released, and the next listener leaves it out. The node controller refuses to start when `-nosni-idle-after` is not over `-nosni-cache` (the filter would keep naming released chains), and warns when it is not over twice `-access-log-flush-interval`. The filter asks again for a destination at most 10 s after it last confirmed it, and only when a new connection comes, so a chain stays as long as new connections arrive. The access log also keeps it: every entry whose server name is a chain's made-up name touches that chain, and a long stream is logged every minute (see "The access log"), so a chain with a request in flight stays. A connection that stays open with no request for longer than the idle time is drained when its chain goes.
- **Adding drains nothing.** Adding a chain adds one chain and one matcher entry, and every other chain is unchanged, so Envoy updates the listener in place and drains no connection. The integration test holds 20 connections across an add. Removing a chain drains that chain only.
- **The namespace.** Only these chains mint under `.nosni.invalid`. The minter refuses such a name unless it is the exact spelling `nosni.Name` gives and its chain exists. The filter closes a ClientHello that sends a name under `.nosni.invalid` itself (counted in `sniff_tls_denied`), so no client SNI reaches a no-SNI chain.

  One gap remains: a ClientHello that stalls past the listener filter timeout reaches the TLS chain with no server name set, and the `sni` mapper there asks for the SNI in the handshake. If that SNI is the made-up name of an existing chain, its leaf is served. Nothing is gained by that. The leaf names an address the client did not connect to, the processor checks the connection's real destination, and only names that already have a chain can be asked for. The SDS ask carries no chain, so the minter cannot tell the two apart.
- **The ACK may be another Envoy's.** The wait takes an ACK of that listener version from any Envoy stream. During a surge rollout two Envoys can hold streams for a moment, and one's ACK could answer for the other. The callout carries no Envoy identity a listener filter can read, so this is left as a rollout limitation: the cost is one connection that fails its handshake while both gateways run.
- **A node controller restart** loses the set. The first listener it pushes has no no-SNI chains, so their connections are drained. For up to 10 s the filter may still name a destination whose chain is gone, and that handshake fails; after that the filter asks again.

The debug page shows `nosni`: `Chains`, `Cap`, `PerSource`, `Added`, `Reused`, `RefusedOverCap`, `RefusedQuota`, `RefusedRate`, `RefusedBad`, `Failed` (not accepted in time) and `Released`. Envoy counts `sniff_nosni` (connections named), `sniff_nosni_callout`, `sniff_nosni_refused` and the histogram `sniff_nosni_callout_ms`.

**Measured** on the integration stack (Docker on a laptop, Envoy 1.40.2), as the time from connect to ServerHello: the first connection to a destination took 26 ms, callout, push and ACK included; the next 20 had a median of 0.52 ms. A destination past the cap was closed in 1 ms. One run; confirm on a real cluster.

**What the chart needs:** `-nosni-chain-cap`, `-nosni-chains-per-source` and `-nosni-idle-after` as values, set with `-listener-filter=module`. Each chain costs Envoy a filter chain, a connection manager and a leaf (about 27 KiB for the leaf alone), and every push re-sends all of them, so the cap bounds both memory and push size.

## The health listener

node-agent probes the gateway to decide whether to keep redirecting. `internal/xds` builds a second listener, `health`, on port 18444 (`-health-port`). It has three paths, each answered by a different process, so one of them dying does not hide the others:

| Path | Answered by | Answer |
|---|---|---|
| `GET /healthz/envoy` | Envoy itself | `200 ok` |
| `GET /healthz/processor` | the processor, on `/run/kubescape-sandbox/processor-health.sock` | 503 until its policy informers have synced, then 200 with `evaluator`, `degradedDecisions`, `stuckEvaluatorCalls` |
| `GET /healthz/certs` | the node controller, on `gateway.sock` | `200 {"canDecrypt": true, "decryptValidUntil": "<RFC 3339>", "rootFingerprint": "<sha256, hex>", "startedAt": "<RFC 3339>", "podUID": "<uid>", "policyWithoutHTTP": true}` |

Any other path is a 404. A process that is down gives a 503 on its own path only. The two routed paths time out at 300 ms, under the probe's own 400 ms.

`policyWithoutHTTP` is always `true`: it tells node-agent that the redirect listener accepts a pod that only policy objects without an `http` section select. node-agent binds such a pod only when the answer has it, so an older gateway does not get a pod it would reset. A rollback to an older gateway has a short window: these pods are already bound, node-agent unbinds them at the reconcile after the older gateway answers, and until then the older gateway resets their new connections.

`/healthz/certs` answers 200 whenever the node controller is up and Envoy has the redirect listener (`egress`) active on this pod's port. On every request the node controller reads Envoy's admin `/listeners` (bounded at 150 ms, inside the health route's 300 ms), so an answer from an Envoy that has since restarted is never reused. Envoy accepts or rejects each listener on its own, so the health listener can serve while the redirect port is taken (by another process, for example). A port another socket holds with `SO_REUSEPORT` (another Envoy with defaults) is not a bind failure: Envoy binds it too and lists `egress`, so this check does not catch that case. Until the redirect listener is listed on its port, the path answers 503, and node-agent counts no certificate answer: it never moves the redirect to such a pod (the blue/green handoff and the return to pair A both need one). The body says whether the node can decrypt: `canDecrypt` is false with no intermediate, or when the one held has less than one leaf lifetime left. `decryptValidUntil` is the earliest expiry among the intermediate and the leaves the node controller holds, and is left out when there is no intermediate.

The listener takes connections from this node only. Its matcher lists the address of every pod on the node (node-agent is one of them), IPv4 and IPv6, the node's own interface addresses and `127.0.0.1` and `::1`; any other source gets no chain and is reset.

Both listeners arrive in one ADS response. An Envoy that starts while the node controller is down opens neither: the probe gets a refused connection, not a healthy answer with no redirect listener behind it.

The listener sets `bypass_overload_manager`, so overload never fails a probe and node-agent keeps the redirect (see "Overload").

## Blue/green upgrade

A gateway upgrade moves traffic from the old pod to the new one with no window. A node has two port pairs: A (`-listener-port`, `-health-port`, 18443 and 18444 in the chart) and B (18445 and 18446). The pods share nothing else: their unix sockets are in a pod-private directory, and only node-agent's `lookup.sock` and `active-port` come from the node.

1. An init container runs `drainctl color` once per pod. It reads node-agent's `/run/kubescape-sandbox-handoff/active-port` (a node directory no gateway pod keeps sockets in, mounted read-only), the listener port node-agent redirects to, takes the other pair (A when there is no file) and writes it with the time and the pod's UID (`$POD_UID`) to the pod's `ports.json`. A file already there is kept, so a container restart keeps the pod's ports.
2. The node controller reads `-ports-file`: it builds both listeners on that pair, and `/healthz/certs` reports `startedAt` and `podUID`. Without a ports file (the shared-port pod) it still reports `podUID` from `$POD_UID`, so node-agent can find the pod it returns the redirect to when the handoff is turned off.
3. node-agent probes the health port of both pairs. When the pair it does not redirect to has been healthy for its healthy period, its `startedAt` is newer (or the active pair is down), and node-agent has attached the outbound limit to the pod with that `podUID`, it writes the new port into its redirect map and then `active-port`. New connections go to the new pod; open ones stay on the old one, whose `SO_ORIGINAL_DST` lookups node-agent keeps answering while it drains.
4. The readiness probe, `drainctl ready -ports ports.json`, passes only once this pod's Envoy has its listeners and `active-port` names this pod's listener. A pod that took its pair beside a pod node-agent redirected to (`activeAtClaim` in `ports.json`) also waits while `active-port` is missing; only a pod that found no file at all (the first install) is ready without one. The DaemonSet (`maxSurge: 1`, `maxUnavailable: 0`) stops the old pod only then. Its preStop runs `drainctl drain`: Envoy stops accepting and serves its open streams until the drain time, then exits. Longer streams are cut.

Turning the handoff on or off is itself an upgrade. **On:** a node-agent that already runs with the handoff has written `active-port`, so the new pod takes the other pair. If the gateway rolls before node-agent has written the file, the new pod takes pair A beside the old one: that first rollout is the shared-port upgrade (both on 18443, with node-agent's `tcp_migrate_req`), and the next one is a handoff. **Off:** a pod without a ports file runs `drainctl ready -active <file> -listener-port <port>` and is not Ready while `active-port` names another port. So when the redirect is still on 18445, the old pod keeps serving until node-agent, started with the handoff off, moves the redirect back to 18443 once the new pod is healthy and limited. With no `active-port` file, the pod is Ready.

If node-agent is down, nothing flips: the new pod stays unready, the old one keeps serving, and the rollout waits on that node. No host sysctl is needed (the shared-port spike needed `tcp_migrate_req`, see `docs/spikes/2026-11-30-rollout-drain.md`).

## Overload

An overloaded gateway keeps the redirect, sheds new requests, and says so in the node status. Two layers shed:

1. **The processor**, first: per-pod and node caps on inference requests in flight. A shed request gets the provider's own overload error (Anthropic 529 `overloaded_error`, OpenAI 503, Bedrock 503 `ServiceUnavailableException`), which the SDKs retry. See the processor doc, "Overload shedding".
2. **Envoy**, as a backstop near its heap limit: `stop_accepting_requests` (bootstrap, above). Envoy rejects these before `ext_proc` runs and before its local reply mappers can tell one provider from another, so the answer is a plain `503 envoy overloaded`, which every SDK also retries as a 5xx.

Envoy's overload actions apply to every connection manager, the health listener's included: measured on 1.40.2 with an injected resource monitor, `stop_accepting_requests` made the health listener answer `503 envoy overloaded` on every path. With `bypass_overload_manager: true` on the health listener only, the same pressure left `/healthz/envoy` at 200 while the redirect listener answered 503. The redirect listener does not bypass.

The node status's `overloaded` is true while an Envoy action that sheds is active, for 30 seconds after Envoy's `downstream_rq_overload_close` counters rise (so a burst between two reads still shows), or for 30 seconds after the processor shed a request at its node limit. `shrink_heap` alone sheds nothing and does not count; neither does a pod at its own limit, which the processor counts in `podLimitSheds`.

For the Envoy container of the gateway DaemonSet, the chart must set a memory limit and start Envoy with `deploy/envoy/run-envoy.sh` (mounted from a ConfigMap, for example), with the bootstrap at `/etc/envoy/envoy.yaml` and `/run/sandbox-gateway` writable.

## Reconcile

`internal/controller` rebuilds the routes and both listeners when the node view changes (pods or policy objects), when the capture config changes, and every 30 seconds, and hands them to the ADS server, which pushes only what changed. Changes that land within 100 ms of each other are built once. The routes are set before the listeners, which name them. Nothing is built before the node view has synced: a listener from half a view would reset pods it does not know yet. Certificates are not part of the loop. A new no-SNI chain runs the same build at once, outside the loop's timing, and one build runs at a time.

## ADS

`internal/ads.Server` serves the delta Aggregated Discovery Service; the state-of-the-world transport is refused.

- **Listeners.** Each listener has a version, the hash of its encoding. A stream gets the listeners whose version differs from what it holds and `removed_resources` for any it holds that are gone. A reconnecting Envoy sends the versions it holds in `initial_resource_versions`, so nothing it already has is sent again; when it already holds every current listener, that counts as accepted, since no ACK will come. For routes, which go only to subscribed names, that holds only once Envoy holds every current route configuration; a reconnect holding `egress_tls` alone is not an acceptance of the set. ACKs and NACKs are tracked by nonce; a NACK is logged with its reason and Envoy keeps the last listeners it accepted. Each listener version set gets a sequence number, and `WaitListenersAcked` returns once Envoy accepted that version or a later one, or fails once such a version was refused. A new no-SNI chain waits on it.
- **Routes.** The same, for the route configurations, except that a stream gets only the names Envoy subscribed to (Envoy subscribes when a listener names them over `rds`). A route NACK is tracked apart from a listener NACK (`/stats`, `routes`) and kicks the reconcile loop. Each push pass takes one snapshot of every kind under one lock and pushes routes, then listeners, from it. The reconcile loop sets routes before listeners, so a pushed listener never comes ahead of the routes set before it, and a host that newly needs its body is never briefly headers-only. (Reading each kind on its own let a pass push the old routes and then a listener set a moment later.)
- **Secrets.** Every name Envoy asks for gets an answer: a leaf, or the name in `removed_resources`, which fails that handshake at once. A refusal is not cached by Envoy; it asks again on the next connection. A stream that ends while a name waits has no one left to answer.
- **Reconnects.** Names Envoy held on the old stream arrive in `initial_resource_versions`. They are adopted without the rate limit, since they were admitted once. A name whose version is current is not sent again. One held from before a node controller restart is minted again and pushed. Names Envoy was still waiting for are asked again in the subscribe list and go through the normal path. Adoption stops as soon as the stream closes.
- **Maintenance.** Every minute (`-renew-every`), and at once when the intermediate is replaced, idle names are released and every leaf whose version moved on since it was sent is pushed on each stream. A release is sent under the same lock as the stream's record of what it holds, so a fresh leaf for that name goes out before it or after it, never in between. If a name is released while its leaf is being read or renewed, a leaf minted in that gap is dropped again, so the authority holds only cached names.

## Minting

`internal/ads.Minter` decides which names get a leaf.

- **Any SNI.** A name is minted if it is a hostname outside the reserved `.invalid` domain. That keeps the no-SNI default out of reach of the SNI path. A made-up no-SNI name (`*.nosni.invalid`) is minted only while its chain exists, with an IP SAN (see "No SNI"). Past that, the intermediate's name constraints decide (see "Name constraints"). The names they forbid are counted as `RefusedInCluster`, apart from the other refused names (`RefusedName`), on the debug page only for now; the field keeps its name, and now counts every name refused by the intermediate's constraints. An IP literal sent as SNI is refused: leaves with an IP SAN come only from the SNI-less path. (`ca.Authority` mints an IP SAN for an IP name and for a made-up no-SNI name.) A name is cached under the spelling Envoy asked for; two spellings that differ in case share one leaf.
- **Name constraints.** A name the current intermediate, or its root, may not sign is refused (`ca.ErrNameConstrained`), by the rules a client's certificate check applies: an excluded domain covers itself and every name under it, one with a leading dot only the names under it, in any case and with or without a trailing dot; with permitted domains set, a name must fall under one of them. A no-SNI leaf's IP SAN is checked against the IP ranges the same way. The check runs before the cap and the rate limit, so a refused name takes no slot or token, and `ca.Authority.Leaf` repeats it, so no leaf a client would reject is served. It reads the intermediate held now. After a replacement, the maintenance pass refuses each held name the new one may not sign, sends it in `removed_resources` and releases it; a name the new one allows is minted on its next ask. The constraints come from the operator, so the node controller works with both of its versions:
  - Older operators exclude `svc` and `cluster.local`, so names under them, and those names themselves, are refused. In-cluster traffic is redirected like any other egress, so TLS to such a name fails at the handshake.
  - Newer operators exclude only their issuer's own service, `<svc>.<ns>.svc` and `<svc>.<ns>.svc.cluster.local` (and names under them). Every other in-cluster name is minted, and that TLS is decrypted and enforced. The upstream is still verified against the public CA bundle (`orig_dst_tls` in `deploy/envoy/envoy.yaml`), so a service on a private CA, the Kubernetes API included, fails upstream verification: the pod gets a 503 after its request is decrypted, until the destination is in the pod's bypass annotation. Credential headers stay masked in capture (`pkg/capture`, `KnownCredentialHeaders`).
  - Short in-cluster names (`my-svc`, `my-svc.ns`) fall under neither domain, so both mint them.
- **Cap.** At most 5000 names are cached (`-name-cap`), new names in flight included. A new name past the cap is refused and counted in `refusedOverCap`; cached names keep working.
- **Global mint rate limit.** New names take a token from one node-wide bucket: 100 per second (`-mint-rate`), burst 50 (`-mint-burst`). A name that finds no token waits for one, up to 1.5 s (`-mint-max-delay`). One whose wait would be longer is refused at once, without waiting first. Both the delayed and the refused names count in `mintRateLimited`. Cached names, renewals and adopted names never take a token. The ask is one SNI with no pod, so the limit cannot be per pod: one pod can use up the node's budget, and new names then fail their handshake for every pod on the node while cached names keep working.
- **One mint per name.** Concurrent asks for the same new name share one mint.
- **Idle release.** A name not asked for or touched (`Minter.Touch`) for 20 minutes (`-idle-after`) is released with `removed_resources` on every stream that holds it, and its leaf is dropped. Connections already open keep working, since each socket keeps its own TLS context. Each name's deadline is moved by up to 25% either way, fixed per name by a hash, so names admitted together (a reconnect adopting thousands at once) are released over a spread of sweeps, not in one. A name released as idle within the last 24 hours is minted again without a rate-limit token, like an adopted name; the set of such names holds at most the cap, oldest dropped first. A name released longer ago takes a token. Envoy asks for a name once and never again while it holds it, so the usage signal comes from the access log: every entry that names it touches it (see "The access log"). A connection idle with no request in flight does not, so its name can still be released; that costs one fresh mint on the next handshake.

## Certificates

`internal/ca.Authority` holds the node's intermediate and the leaves signed with it. The intermediate's key stays in the process's memory.

- A leaf lives one hour (`-leaf-ttl`) and is re-minted once it is past half of that. The maintenance pass asks for each cached leaf every minute and pushes the ones that changed, so a leaf is renewed well before it expires. Envoy never asks again on its own.
- A leaf's chain is the leaf and the intermediate. Pods trust the root.
- No leaf is minted for a name the intermediate's or the root's name constraints forbid (`ca.ErrNameConstrained`); `Authority.Signable` answers the same question without minting.
- Replacing the intermediate drops every leaf. The maintenance pass that the replacement triggers mints them again and pushes them at once.
- Once the intermediate has expired, no leaf is minted or handed out (`ca.ErrIntermediateExpired`), cached ones included. New asks are refused, and the next maintenance pass (within `-renew-every`) sends every name a stream holds in `removed_resources`, so Envoy stops serving the expired leaves. With a new intermediate, the next ask for a name mints it again.
- `Authority.State` reports `CanDecrypt` (false when there is no intermediate, or the one held has less than one leaf lifetime left), `ValidUntil` (the earliest expiry among the leaves held and the intermediate) and the root's SHA-256 fingerprint. The leaves held are exactly the cached names.

### The intermediate from the operator

The operator holds one root for the cluster and signs a short-lived intermediate for each node (see the operator's `docs/features/sandbox-gateway-ca.md`). `internal/intermediate.Client` gets it, when `-issuer-url` is set:

1. It makes a new ECDSA P-256 key in memory for every request. The key is never written to disk and never sent: the request carries only a CSR.
2. It posts `{"csr": "<PEM>", "node": "<-node-name>"}` to `<-issuer-url>/v1/sandbox-gateway/intermediates` with `Authorization: Bearer <token>`. The token is read from `-issuer-token` on every request, since the kubelet rotates it.
3. The TLS connection trusts only the roots in `-trust-bundle` (the trust ConfigMap's `ca.crt`), which is also read on every request. The serving certificate must be signed by a root itself, so a node intermediate cannot pose as the issuer. Proxy settings are ignored and redirects are not followed, so the token goes to that endpoint or nowhere.
4. A 200 answer is installed only if all of these hold. Otherwise it is dropped and counted as a failure:
   - the certificate is for our key;
   - it is a CA with path length 0 that may sign certificates;
   - the fingerprint of the returned `root` equals `rootFingerprint`;
   - that root is in the trust bundle;
   - the certificate chains to that root and is valid now.
5. The certificate, the key and the root go to `ca.Authority.Replace`. Every leaf is dropped and minted again under the new intermediate, and the ADS server pushes them at once. `/healthz/certs` then reports that root's `rootFingerprint`.

Renewal:

- **Half life.** Renewal is due at 45–55% of the intermediate's remaining life when it arrived. With the operator's 24 hours, that is about 12 hours.
- **Failures.** Any refusal (400, 401, 403, 429, 5xx), a network error or a refused answer backs off from 2 seconds, doubling, ±20%, up to 5 minutes. A 429 waits at least its `Retry-After` (also capped at 5 minutes), so repeated 429s still back off. A process restarted within the operator's 30-second per-node limit gets a 429 and waits it out.
- **Keep the current one.** While renewals fail, the current intermediate keeps signing until it expires. `canDecrypt` goes false once less than one leaf lifetime (`-leaf-ttl`) is left, and true again when a renewal arrives.
- **Startup.** Until the first answer there is no intermediate: leaf asks are refused and `canDecrypt` is false. The listeners are served anyway.

Rotation: the client reads `-trust-bundle` and `-rotation-file` every 30 seconds. The operator decides which root signs; the client only asks again early, at a random point in the next 30 seconds, when:

- our root has left the bundle;
- `rotation.json` lists our root as neither `currentRoot` nor `nextRoot` (the window ended and the file moved on, or an emergency rotation);
- `windowEnds` has passed and our root is not `nextRoot`, even before the file is rewritten.

While a window is open, the operator moves a node to the next root only once every prepared pod on it trusts that root, and the client cannot tell when that is. The node moves at its next half-life renewal after that point. Each distinct state of the two files triggers at most one early request. If the operator still signs from the old root, that answer is installed and the client waits for the next change.

`-dev-self-signed` keeps the stand-in for test stacks with no operator: `ca.SelfSigned` signs the intermediate (24 hours, `-intermediate-ttl`, replaced at half) from a root it creates in memory. `-ca-cert`, `-ca-key` and `-gen-ca` put that root on disk, for test stacks whose client has to trust it. They are refused without `-dev-self-signed`. The process does not start unless exactly one of `-issuer-url` and `-dev-self-signed` is set.

### What the chart needs

For the node-controller container of the gateway DaemonSet, which runs in the operator's namespace as the service account the operator expects (`sandboxGateway.serviceAccount`, default `sandbox-gateway`):

- `-issuer-url=https://<operator service>.<namespace>.svc:8446`.
- A projected service-account token volume with `audience: sandbox-gateway.kubescape.io`, mounted on the node-controller container only, at `/var/run/secrets/sandbox-gateway/token` (`-issuer-token`). The token is bound to the pod, which is what the operator checks. It is separate from the default service-account token, which the API client keeps using.
- `NODE_NAME` from the downward API (`fieldRef: spec.nodeName`). The operator refuses a `node` that is not the token's pod's node.
- The ConfigMap `sandbox-gateway-trust` mounted read-only at `/etc/sandbox-gateway/trust`, with keys `ca.crt` and `rotation.json` (`-trust-bundle`, `-rotation-file`). Mount the whole ConfigMap, not a `subPath`, because the kubelet does not update `subPath` mounts.
- Network access from the gateway pods to the operator's pods on TCP 8446. The operator's NetworkPolicy has to admit them. The gateway is on the host network, so that usually means admitting the node addresses.

## The capture config

The processor records by the capture config. The node controller downloads it from the backend and hands it to the processor through a file (`internal/captureconfig`). With no `-report-receiver-url` nothing is downloaded, and the processor's own `-capture-config` file, if any, is the config.

The download:

- `GET <-report-receiver-url>/cloud/v1/aiSandbox/config?customerGUID=<account>&clusterName=<cluster>` with the access key in `X-API-KEY`. The cluster name comes from the cloud config (`-cloud-config`, `clusterName`); the account from the cloud secret's `account` file under `-credentials-dir`, else the cloud config's `accountID`; the key from the secret's `accessKey` file. All three are read on every download, so a rotated secret is used at the next one. No account is an error. The URL must be `https`: the key would otherwise cross the network in cleartext. Plain `http` is accepted only to a loopback host (test stacks); any other URL, or one with no host, stops the node controller at start.
- Once at start. Until the first good download it retries after 5 seconds, doubling up to the interval and then staying there, so a fresh pod whose first download fails does not wait a full interval. A download cut short by shutdown is not logged as a failure. After that, every 5 minutes (`-capture-config-interval`). Each download is bounded at 20 seconds. Only a 200 is accepted, and a body over 1 MiB is refused. Redirects are not followed, so the key goes to that endpoint or nowhere. Errors name the endpoint without the query, so the account and cluster name stay out of logs and `last_error`.
- The body is parsed by `capture.ParseDownloaded`. It ignores fields the gateway does not read (`tlsOffsets`, the volume caps, the agent toggles and any added later), so a newer backend does not break an older gateway. It refuses a `protocolVersion` whose major is not `1`. A `null` body is refused. `enabled` must be `true` for anything to be recorded; `false` or missing gives an empty config, which records nothing, and the rest of the payload is not checked, so a disabled config with a level a newer backend added still switches capture off. With `enabled: true`, any value the gateway reads that is bad (an unknown level, a negative cap) refuses the payload. A missing `protocolVersion` is accepted.
- The parsed config is written only when it differs from the last one written, compared field by field, or when the file has gone away; a reordered or re-spaced body, or a change in a field the gateway ignores, writes nothing. It is written to `-capture-config-file` as a temp file in the same directory renamed over the old one, in the form the processor's strict parser reads, without HTML escaping. A result over 1 MiB, which the processor would not read, is refused and counted as a failure.
- Any failure (a network error, a timeout, a status other than 200, an oversized body, a payload that does not parse, a failed write) leaves the file as it is: the processor keeps recording by the last good config. Nothing switches capture off on failures. Before the first good download there is no file, and the processor records nothing. The file is in an `emptyDir`, so it outlives a node controller restart.

The processor reloads the file when it changes; see the processor doc. The node controller reads the same file back (every 5 seconds) for the routes, so with no download `-capture-config-file` must name the file the processor reads. Failures are logged and counted on the debug server (`/stats`, `capture_config`: `fetches`, `failures`, `applied`, `last_success_unix`, `last_error`). The node status has no capture config field yet.

What the chart needs for the download:

- `-report-receiver-url`: the report receiver's base URL, `https`.
- The cloud config ConfigMap's `clusterData.json` at `/etc/config/clusterData.json` and the cloud secret (`account`, `accessKey`) at `/etc/credentials`, both read-only, on the node-controller container only. Mount the secret as a directory, not a `subPath`, so a rotated key reaches the file.
- An `emptyDir` mounted at `/run/sandbox-gateway-capture`, writable in the node-controller container and read-only in the processor, and the processor started with `-capture-config=/run/sandbox-gateway-capture/config.json`. It is not `/run/kubescape-sandbox`, which node-agent mounts too, nor `/run/sandbox-gateway`, which holds Envoy's admin socket.
- Egress from the gateway pods to the report receiver.

## Node status

`internal/nodestatus` writes one `SandboxGatewayNodeStatus` object per node (`kubescape.io/v1alpha1`, cluster-scoped, named after the node). It is a snapshot: every field is written each time, and `observedAt` says how old it is. A reader must check `observedAt` and not only that the object exists.

| Field | From |
|---|---|
| `envoy.up`, `envoy.version` | Envoy's admin socket (`/server_info`); down when it does not answer or is not live |
| `processor.up`, `processor.evaluator` | the processor's health path; `unavailable` unless it answers 200 and says `available` |
| `nodeController.up` | true while at least one Envoy has an ADS stream open |
| `overloaded` | true while an Envoy `overload.*.active` gauge other than `shrink_heap` is set, for 30 seconds after Envoy's `http.*.downstream_rq_overload_close` counters rise, or while the processor's health body says `overloaded` (a node-limit shed in the last 30 seconds) |
| `names.cached`, `names.minted`, `names.cap` | the minter: names cached now, new names minted since start, the cap |
| `mintRateLimited` | new names the rate limit delayed or refused since start |
| `refusedOverCap` | new names refused over the cap since start |
| `degradedDecisions` | the processor's count; while the processor is down, the last one it reported |
| `decryptValidUntil` | the node controller's own certificate state (`Authority.State`), not Envoy's stats; absent with no intermediate |
| `failures`, `failuresDropped` | the failure reports (see "Failure reports"): pairs of pod, host and kind with a count, `firstSeen` and `lastSeen`, the highest counts first; read at most every `-failure-report-interval` |

The object is written when it changes and at least every 30 seconds, never more often than every 5.

The writer creates the object if it is missing, with an owner reference to the Node so it is collected when the node goes. The reference does not block the Node's deletion. If the Node cannot be read the object is created without an owner. The status goes through the `status` subresource with the resource version just read.

RBAC it needs: `get` and `create` on `sandboxgatewaynodestatuses`, `update` on `sandboxgatewaynodestatuses/status`, and `get` on `nodes` for the owner reference.

With `-view-file` there is no API server and no status object is written. The debug server's `/stats` shows the status as it would be written, under `status`.

## Flags

| Flag | Default | |
|---|---|---|
| `-listen` | `unix:///run/kubescape-sandbox/xds.sock` | the ADS server |
| `-gateway-socket` | `unix:///run/kubescape-sandbox/gateway.sock` | the certificate health path and `POST /v1/nosni-chains`; neither is authenticated, so never give it a `host:port` |
| `-envoy-admin` | `/run/sandbox-gateway/envoy-admin.sock` | Envoy's admin socket |
| `-node-name` | `$NODE_NAME` | the node whose pods are watched |
| `-name-cap` | 5000 | names with a cached leaf |
| `-mint-rate`, `-mint-burst`, `-mint-max-delay` | 100, 50, 1.5s | the global mint rate limit; a negative rate turns it off |
| `-idle-after` | 20m | idle release; negative never releases |
| `-access-log-listen` | `unix:///run/kubescape-sandbox/access-log.sock` | the access log service |
| `-access-log-flush-interval` | 1m | how often a long HTTP stream is logged before it ends; at least 1ms, and keep it under half of `-idle-after` |
| `-failure-report-interval` | 1m | how often the failure reports are written to the node status |
| `-failures-per-pod` | 16 | most (host, kind) pairs kept per pod; the node keeps at most 64 |
| `-failure-ttl` | 1h | forget a pair not seen for this long |
| `-leaf-ttl`, `-renew-every` | 1h, 1m | leaves |
| `-issuer-url` | | base URL of the operator's signing endpoint (https); see "The intermediate from the operator" |
| `-issuer-token` | `/var/run/secrets/sandbox-gateway/token` | projected token, audience `sandbox-gateway.kubescape.io` |
| `-trust-bundle`, `-rotation-file` | `/etc/sandbox-gateway/trust/ca.crt`, `/etc/sandbox-gateway/trust/rotation.json` | the trust ConfigMap |
| `-dev-self-signed` | off | the stand-in intermediate, for test stacks |
| `-intermediate-ttl`, `-ca-cert`, `-ca-key`, `-gen-ca` | 24h | the stand-in intermediate; only with `-dev-self-signed` |
| `-listener-port`, `-health-port` | 18443, 18444 | the redirect and health listeners |
| `-ports-file` | empty | the pod's pair from `drainctl color`; overrides the two above and reports `startedAt` and `podUID` (see "Blue/green upgrade") |
| `-listener-filter-timeout` | 1s | wait for a client's first bytes before L4 |
| `-listener-filter` | `stock` | protocol detection: `stock` (Envoy's inspectors) or `module` (the `sniff` filter; needs the gateway's Envoy image) |
| `-tls-connect-timeout` | 5s | `transport_socket_connect_timeout` on the TLS and no-SNI chains |
| `-nosni-chain-cap` | 64 | with `-listener-filter=module`: most destinations with a no-SNI chain; 0 turns no-SNI chains off |
| `-nosni-idle-after` | 10m | release a no-SNI chain not asked for in this long; must be over `-nosni-cache`; negative never releases |
| `-nosni-chains-per-source` | 0 (a quarter of the cap, at least 1) | most no-SNI chains one pod address may add |
| `-nosni-cache` | 10s | how long the sniff filter uses a confirmed chain before asking again |
| `-tls-cluster` | `orig_dst_tls` (`orig_dst_tls_netns` with `-netns-upstream`) | the bootstrap cluster decrypted TLS requests go to; test stacks point it at a mock |
| `-netns-upstream` | off | open every upstream connection in the source pod's network namespace; see "Upstream from the pod's network namespace" |
| `-netns-link-dir` | `/run/kubescape-sandbox/netns` | with `-netns-upstream`: the virtual directory the filter state names (`<dir>/<pod ip:port>`), the shim's `NETNS_SHIM_PREFIX`; never opened |
| `-processor-health-socket` | `/run/kubescape-sandbox/processor-health.sock` | read for the node status |
| `-report-receiver-url` | | base URL (https) the capture config is downloaded from; empty turns the download off |
| `-cloud-config` | `/etc/config/clusterData.json` | cluster name and account for the download |
| `-credentials-dir` | `/etc/credentials` | the cloud secret (`account`, `accessKey`), read on every download |
| `-capture-config-file` | `/run/sandbox-gateway-capture/config.json` | where the downloaded capture config is written for the processor, and read back for the routes |
| `-stream-all-bodies` | off | stream every request body, whatever the processor declares |
| `-capture-config-interval` | 5m | how often the capture config is downloaded |
| `-view-file` | | pods and policy objects from a YAML file, for test stacks; no status object is written |
| `-debug-addr` | off | `/stats`, `/debug/vars` and `/names` (the cached names), no authentication |

Sockets are created with mode 0660. `SANDBOX_GATEWAY_SOCKET_GID` sets their group, so Envoy can connect.

## Body mode per route

`ext_proc` runs `FULL_DUPLEX_STREAMED` on every request in the connection manager, and each route can turn bodies off with `ExtProcPerRoute`: headers sent, bodies `NONE`, request trailers skipped, response trailers sent. The last keeps the ext_proc stream open until the response ends, so a capped request holds its in-flight slot (see below). Only a request whose body the processor needs streams it. `Config.Routes` (`internal/xds/routes.go`) builds the same route list for both chains; only the upstream cluster differs. Upgrade twins go before streamed routes on every chain, and before every route on the TLS chains (see "Upgrades").

Which routes stream:

- With no capture config read yet, one route streams everything, as every request did before.
- MCP-shaped requests always stream, on any host: one with an `mcp-protocol-version`, `mcp-session-id` or `mcp-method` header, and a POST whose `accept` lists `text/event-stream` (every streamable HTTP client POST, `initialize` included, accepts it). The deny can then answer the call by its id, and an `mcp.method` rule can read it, even for a server that is an arbitrary host. A POST that accepts only JSON, or a GET that accepts an event stream, does not match these routes.
- Under MCP confinement a POST whose body may be JSON streams too, on any host: one whose `content-type` mentions `json` (any case) or that has none. A JSON-RPC POST without the MCP headers or the event-stream `accept` is MCP only by its body, so without this route it would sit on a headers-only route and fall to the `other` default instead of `destClass: [mcp]`, an `mcp.server` rule or `default.mcp`. Confinement is any policy object that selects a pod on the node with a target or exception naming `destClass: mcp`, `mcp.server` or `mcp.method`, or with a `default.mcp` other than `allow`. Without one these routes are not built, and other POSTs follow the capture config.
- A policy rule that reads the body streams the hosts it names: a rule with an `llm` `model` or `account`, or an `mcp` `method`, in its target or in one of its exceptions, in a policy object that selects a pod on the node. Its hosts are the target's `host` and `mcp.server` entries. This catches a client that skips the MCP headers, including one that sends the body in UTF-16, which the processor marks `Unreadable` so an `mcp.method` deny still holds. Every `mcp.server` entry, in a target or an exception, streams too: an `mcp.server` part matches only an MCP request, and a request without the MCP headers is MCP only by its body. Rules decided from the host alone (`host`, `destClass`, `llm` `provider` or `region`) read no body. A body-reading rule with no `host` or `mcp.server`, or with a host entry the routes cannot express (an invalid or over-long pattern, an IPv6 literal), streams every route, and nothing else is built. Each other host entry gets its own route, matched as the evaluator matches it (a name exactly, or a pattern, which the evaluator matches with up to two trailing dots; the pattern is written once, followed by `\.{0,2}`, so a 252-character pattern with 120 stars still fits).
- Until the processor says it needs only the bodies the policies show, every route streams. Its health body carries `"bodies":"per-route"` or `"all"`: the built-in rule evaluator (or none) says `per-route`, and a build that registers its own evaluator says `all`, since it may read any body. The node controller asks every 5 seconds (`internal/controller.Bodies`); no answer keeps the last one. `-stream-all-bodies` streams every route whatever the processor says.
- A capture rule at level `full` streams; `headers` and `none` do not. The default level decides the last route.

Order. The capture config's rules are first match, and Envoy's virtual host domains would reorder them (an exact name beats `*.example.com`, which beats a prefix). So there is one virtual host `*`, and the routes are in the capture config's order, each matching on header matchers: `:scheme` exact (case-insensitive) for `protocol`, an RE2 regex on `:authority` for `host`, `hostPrefix` and `hostSuffix`, and `:path` contains for `pathContains`. The regexes match the host as the capture config normalizes it: case-insensitive, with an optional `:port` and one trailing dot dropped. Streaming more than a rule asks for only costs work, so the routes that just stream come first: an `:authority` with a bracket or two colons (an IPv6 literal, or a value whose host is not cut at one colon), then the MCP-shaped requests, then the JSON POSTs under MCP confinement, then the policy hosts, then the capture rules in order, then the default. Routes just before the last that have its mode are dropped. An IP-literal rule host is first read in canonical form, as the capture config reads it, so an IPv4-mapped one (`::ffff:10.0.0.1`) gets the route of its IPv4 host. A rule host still with a colon or a bracket (an IPv6 literal) matches no host these routes see and is left out: IPv6 authorities stream anyway.

Every regex is kept within RE2 program size 1024, half the bootstrap's limit. Its size is estimated from Go's compiled program (measured on 1.40.2: RE2's is Go's plus about 4 for a plain host, up to 1.3 times Go's for many-star patterns). A host longer than 253 characters or a regex over that size cannot be expressed: a `full` capture rule or a policy host like that streams every route, and a `headers` or `none` rule is left out (falling through to a later rule only ever streams more). Envoy refusing a route set anyway (a bootstrap without the raised limit, for one) makes the ADS server kick the loop, which then sets one route that streams everything in place of the refused set (`/stats` `route_fallbacks`). The same fallback covers routes that cannot be built. A route failure never holds back the listeners.

`internal/xds/routes_test.go` checks the order against `capture.Policy.Level` itself: 400 random configs over hosts with ports, trailing dots, case, IPv6 literals and paths with queries, each request routed by an RE2 simulation of Envoy's first match (Go's `regexp` is RE2). A config where Envoy's domain precedence would differ (`hostPrefix: api.` full before `host: api.example.com` headers) streams `api.example.com`; the same rules in Envoy's precedence would not, and the check sees it.

### Upgrades

An HTTP/1.1 upgrade (WebSocket) cannot go over HTTP/2 to an upstream without extended CONNECT (RFC 8441), which most servers lack: on `orig_dst_tls`, which picks h2 by ALPN, Envoy answered `502` with flag `UPE`. So on the TLS and no-SNI chains each route has a twin just before it that also matches a present `upgrade` header and goes to `orig_dst_tls_h1` (`orig_dst_tls_netns_h1` with `-netns-upstream`), which offers only `http/1.1`. A TLS cluster named with `-tls-cluster` (a test stack's mock) has no `_h1` twin, so its upgrades stay on it. The plain HTTP chain keeps `orig_dst`, which speaks the downstream's protocol: an HTTP/1.1 upgrade stays HTTP/1.1.

An upgraded stream must not stream through the main `ext_proc`. For an upgraded HTTP/1 stream Envoy takes the upstream's close as a stream reset (flag `UC`), and in `FULL_DUPLEX_STREAMED` the last chunk, the server's WebSocket close frame sent just before it closes the connection, is still with the processor; the reset drops it and the client never reads the close (measured on 1.40.2 in the component test: 4 to 6 of 6 CNI/mesh pairs lost it; with the server waiting 500 ms after its close frame, 12 of 12 got it). So a streamed route's upgrade twin, on every chain, runs the main `ext_proc` headers-only, with gRPC metadata `x-sandbox-observed: true`, and turns on `sandbox.ext_proc_observer`. The observer sends the frames both ways without waiting for an answer, so nothing holds a frame, and keeps its stream for `deferred_close_timeout` after the HTTP stream ends, so the last frames still reach the processor. The main filter still decides the upgrade at its headers, as before (the evaluator never reads frames); the processor joins the observer's counts to the record (see the processor doc). A headers-only route's twin stays headers-only with no observer, as before. The twin keeps its route's `accept-encoding: identity`.

The node controller and the bootstrap ship together in the chart. A bootstrap without the `_h1` clusters under a newer node controller would answer upgrades on the TLS chains with `503` (no cluster). Likewise the node controller and the processor in one gateway pod must both have the observer (the chart sets both images): an older processor would take each observer stream for a transaction of its own, reject it for having no source address and emit a `rejected` record, and the upgrade's own record would have no frame counts.

The processor gets `protocol_config` with `request_body_mode: NONE` on a headers-only route and decides the request at its headers (see the processor doc). The record says `headers_only`. On a headers-only route `Classify` reads an error, not an empty body, so a request to a model provider has a model that cannot be read: a deny on a model or account matches it, an allow does not. That covers the seconds after a policy or capture config change before the routes follow (each side reads on its own check): such a request fails closed, and a newly `full` capture host is recorded at headers only.

With bodies `NONE`, Envoy's `message_timeout` (default 200 ms) applies to the processor's answer to the headers, which can take a node-agent lookup (2 s), a DNS lookup (2 s), two evaluator calls (`-chunk-budget`, 3 s each) and a deny answer. The connection manager sets 15 s (`extproc.MessageTimeout`), and the processor refuses to start with a `-chunk-budget` whose sum would exceed it. Measured on 1.40.2 before it was set: with the processor answering the headers after 1 s, a headers-only request got `504`.

### A route change drains nothing

Routes come over RDS on the same delta ADS stream, so a capture config or policy change replaces no filter chain. Measured on Envoy 1.40.2 in `test/integration/run.sh`, with Envoy run with `--drain-time-s 2 --drain-strategy immediate`:

A 10-second SSE stream (`streamcheck --model slow`, HTTP/2 on the TLS chain) is open while the capture config file changes. Envoy's counters before and after (`/stats` on the admin socket), and the client's result:

```
before: listener_modified=0 in_place_updated=0 rds_update_success=1
{"status":200,"proto":"HTTP/2.0",...,"events":45,"content_deltas":40,"stop_reason":"end_turn","message_stop":true}
after:  listener_modified=0 in_place_updated=0 rds_update_success=2
```

The route update was applied (`rds.egress_tls.update_success` rose), no listener or chain changed, and the stream completed. Requests after the update took the new routes (see "What the tests cover"). The control: the same stream while the TLS chain changes (the node controller restarted with `-tls-connect-timeout 4s`) ends with `unexpected EOF` about 2 seconds later, and `listener_in_place_updated` goes from 0 to 1. On a chain change Envoy drains the old chain and closes its connections at the drain time. Before this change the routes were inline in the chains, so any route change was that chain change. The fallback (the processor answering `mode_override`) was not needed.

Envoy sends `protocol_config` with the route's overridden mode: on a headers-only route the processor's record shows `headers_only: true`, `request_bytes` 0 and `response_chunks` 0.

## Node view

`internal/nodeview` says which pods reach the redirect listener. It watches four resources and needs `list` and `watch` on each:

| Resource | Why |
|---|---|
| `pods`, with the field selector `spec.nodeName` | the pods on this node, their labels and addresses |
| `namespaces` | a `ClusterSandboxPolicy` selects namespaces by label |
| `sandboxpolicies`, `clustersandboxpolicies` (`kubescape.io`) | selectors |

A policy object applies to a pod when its selector matches the pod and `spec.mode` is not `off`. An object with no `http` section applies too: node-agent redirects a sandboxed pod for observation before any gateway rule exists, so the listener must accept it. Such an object never puts a pod in enforce mode and adds no `http` section to the routes. A `SandboxPolicy` selects pods in its own namespace. A `ClusterSandboxPolicy` also needs its namespace selector to match the pod's namespace; the empty selector matches every namespace, and an object with no namespace selector selects nothing.

The view does not check whether node-agent has bound the pod. An unbound pod is never redirected, so its entry is not used.

Pods the view leaves out:

- a pod on another node, a pod with no address yet, and a pod that has finished (its address may already belong to another pod);
- a pod on the host network. Its connections carry the node's address, which every host process shares, so it never reaches the redirect listener.

A pod is in enforce mode (`Pod.Enforce`) when any policy object that applies to it has `spec.mode: enforce`, or an `http` deny rule with `mode: enforce`, or a `deny` default whose own `defaultMode` is `enforce` (a rule's or a default's own mode overrides the policy's, as in the evaluator; an enforce allow rule or allow default blocks nothing); otherwise it is audited. With the module, the mode picks the pod's L4 chain.

`Snapshot.HTTP` holds the `http` sections of the policy objects that have one and select at least one pod on the node, in namespace and name order. The routes read them (see "Body mode per route").

`Snapshot.OnNode` lists the address of every pod on the node, selected or not. The health listener uses it to accept on-node sources only.

`LoadStatic` builds the same view from a YAML file of `Pod`, `Namespace` and policy objects, for test programs with no API server.

## What the tests cover

`internal/ads` runs the ADS server over a real gRPC transport (bufconn), with `-race` in CI:

| Rule | Check |
|---|---|
| Every ask is answered | eleven names at once under a cap of 3 and a rate limit: each gets a leaf or a refusal; the no-SNI default, a `.invalid` name and an IP literal are refused. Negative control: with a leaf source that never returns, the same collector reports silence |
| The rate limit delays, then refuses | with one token left, one name gets its leaf after the wait and the next is refused at once, without waiting. Negative control: with no limit all three are minted at once |
| The cap refuses and counts | a name past the cap is refused and counted, and refused again when asked again; cached names keep working. Negative control: once a name goes idle the slot frees and the new name is minted |
| Touch in any case | a name touched in another case keeps every cached spelling, and an uncached name is a no-op; the idle name next to them is released |
| Idle release | an idle name goes out in `removed_resources`, a touched one stays, and a released name asked again gets a new leaf. 1,000 names adopted together are not all released in the nominal sweep (negative control: with no jitter they are); a released name comes back without a token while a new name is refused (negative control), and one released past the window takes a token |
| `nodeController.up` | true only while a stream is open |
| Renewal | nothing is pushed before half the leaf's life; past it the new leaf is pushed with a later expiry |
| A new intermediate | every cached leaf is pushed again |
| An expired intermediate | past its expiry the maintenance pass refuses every held name, and new and cached asks are refused; a new intermediate serves again. Negative control: an hour before expiry nothing is refused. `internal/ca` also checks that a second before expiry still mints and expiry itself does not |
| Name constraints, older operator | with an intermediate excluding `svc` and `cluster.local`, `api.default.svc`, `cluster.local` and names under them are refused and counted in `RefusedInCluster`, not `RefusedName`; a malformed name under them gets the generic refusal. Negative control: look-alikes such as `svc.example.com`, `xcluster.local` and `my-svc.ns` are minted and verify |
| Name constraints, newer operator | with an intermediate excluding only `operator.kubescape.svc` and `operator.kubescape.svc.cluster.local`, `api.default.svc` and `kubernetes.default.svc.cluster.local` mint and verify to the root through the intermediate (`crypto/x509`); the issuer names, in any case and with names under them, stay refused. Negative control: a leaf for an issuer name forged past the refusal fails `crypto/x509` verification, and one for `api.default.svc` passes |
| Rotation and constraints | a move from the wide exclusion to the narrow one starts minting `api.default.svc`; a move back refuses the cached name and releases it, and the maintenance pass sends it in `removed_resources` while an allowed name is renewed. Permitted domains bound what mints. A refusal takes no rate-limit token (negative control: the next allowed name spends it). Each test failed with its part of the check removed |
| Reconnects | held names are adopted without the rate limit; a held name whose version is current is not sent again but is still renewed |
| Listeners | nothing before the first set; deltas with `removed_resources`; ACK and NACK tracked; a reconnecting Envoy gets only what it lacks |
| Routes | nothing before Envoy asks; only subscribed names; ACK tracked and a NACK kept apart from the listeners'. Negative control: a change to an unsubscribed name sends nothing |
| A route change pushes no listener | after a route change only a route response comes. Negative control: a listener change pushes the listener |
| Routes across a reconnect | held route versions are not sent again. Negative control: a stale one is |
| The wait for Envoy | `WaitListenersAcked` returns on the ACK of the version waited for or a later one, fails on a NACK of it, and times out with no answer; a reconnect holding every listener answers it too |
| No-SNI leaves and the SNI cap | no-SNI leaves never take an SNI slot, before or after they are released (`-name-cap 1` with two no-SNI leaves still takes one SNI name) |
| Constraints match `crypto/x509` (`internal/ca`) | over 690 pairs of constraints (excluded and permitted DNS domains with and without a leading dot, mixed case, excluded on the root, IPv4 and IPv6 ranges) and names (trailing dot, mixed case, look-alikes, IP literals, no-SNI names), the check agrees with `crypto/x509` verifying a real leaf; 169 of them are refused. Each broken rule (leading dot, label boundary, case, IP ranges) fails it. `Authority.Leaf` refuses what the intermediate or the root forbids and re-reads them after `Replace` (negative control: with the root's constraints ignored, that test fails). An IP leaf (no-SNI or IP literal) carries no CN, so OpenSSL, which checks a hostname-like CN against DNS constraints when there is no DNS SAN, accepts it under `permitted example.com` and `excluded invalid` (`openssl verify`, skipped without openssl; negative control: the same leaf with its name as CN is a subtree violation) |
| No-SNI leaves | a made-up name is refused until its chain exists, then minted with the destination's IP SAN and no DNS SAN, taking no token and no cap slot; other spellings are refused even when the hook says yes. `Admit` shares the mint bucket and refuses at once when the token would come after the caller's deadline |

`internal/nosni` checks the chains with a fake Envoy that ACKs after a delay, under `-race`. Every test below was run once with the code it checks broken, and failed:

| Rule | Check |
|---|---|
| Names | the shared vectors (`modules/wire/testdata/nosni-names.txt`) give the same names in Go and Rust; `Parse` takes only the exact spelling `Name` gives. Fuzzed: `FuzzParse`, `FuzzName`, `FuzzParseRequest` |
| Add waits for Envoy | a new chain returns only after Envoy accepted it; a known one returns at once with no push |
| Coalescing | 40 asks for 20 new destinations make at most 3 pushes (broken: 20); asks that come while a push waits for its ACK go in one next push |
| Per-pod quota | a pod past its share is refused while another pod adds its own and reuses the first pod's chain for free; a release gives the slot back; with no source no quota applies; the handler answers 429 |
| Deadlines and idle | the answer's deadline is 9/10 of the smaller of the configured budget and the filter's `timeout_ms`, with the ACK wait and coalescing inside it; `CheckIdle` refuses an idle release at or under the filter cache and warns at or under twice the flush interval; a caller that goes away while waiting for a token gets its own error, not a rate-limit refusal |
| Cap, rate limit, failures | past the cap a new chain is refused and others keep working; a refused token drops the chain unpushed; a chain Envoy does not accept in time, or a failed push, is dropped and the next listener is asked for; a chain waiting for its token is not in the listener |
| Idle release | a chain not asked for in `IdleAfter` goes, one asked for again stays, and its leaf may no longer be minted |
| The HTTP answer | 200 with the name, 429 at the cap or rate limit, 400 for a bad body, 503 when Envoy does not accept it |

`internal/xds/nosni_test.go`: each destination gets a chain with its own `static_name` secret and the TLS chain's connection manager (stat prefix and routes `egress_nosni`); the matcher sends only the made-up name to it (SNI traffic to the same IP goes to `tls`); adding a chain leaves every other chain and the sniff filter's config unchanged, so Envoy updates in place; the sniff filter gets its callout settings only with no-SNI chains on. `internal/extproc`: the host rule on a no-SNI chain, with and without `-nosni-named-host`, makes no lookup, and the record says `no_sni`.

`internal/xds/netns_test.go`: with `-netns-upstream`, every chain of the stock, module and no-SNI listeners (the chains the matcher can pick, each checked to be among the listener's) starts with the exact `set_filter_state` filter, once; chains and routes name only `orig_dst_netns`, `orig_dst_tls_netns` and `orig_dst_tls_netns_h1`; with it off the listener is unchanged; the health listener has no filter; a node cluster or a bad link dir is refused. `bootstrap_test.go` checks the three netns clusters' bind, selector and pools, that they otherwise equal `orig_dst`, `orig_dst_tls` and `orig_dst_tls_h1`, and keepalive on all six upstream clusters; that both plain clusters follow the downstream's protocol; that each `_h1` cluster is its TLS cluster with HTTP/1.1 only (explicit HTTP/1, ALPN `http/1.1`); and that all four TLS clusters offer P-384 after Envoy's default curves. Negative control: on the bootstrap before these clusters, the last three fail and the cluster check names both `_h1` clusters. Negative control: with the filter left off the last chain, the test names that chain in each shape.

`internal/netnsshim` builds the shim and a client that makes Envoy's calls, under `LD_PRELOAD`, against a fake connector and a local echo server (it needs a C compiler; without one it skips, or fails when `CI` is set): a handed socket with the bind no-op, `EINPROGRESS` and data through it, over IPv4 and IPv6; a blocking socket whose connect waits; the connector's errno on `setns`; an answer without a socket or with a socket of the wrong family refused (`EPROTO`); a dead socket on a family mismatch; `EPERM` for another destination and `EINVAL` for another bind address; a descriptor number reused after a close is a plain socket again; a connector that does not answer times out in about 2 s; a missing connector fails `setns`; plain sockets are untouched; one request per connection. The listener port goes in the request. The shim does not ask again after a refusal: `EINVAL`, `EACCES`, or the connector's `EPERM` for another listener port each give one request. `setns` then fails with that errno. Negative controls: without the bind no-op, the cookie check or the dead socket, the matching cases fail. `TestConnectorCheck` builds `netns-connector-check`: it passes only on `ok\n`, not on an `err`, a socket reply, a closed connection or no connector; `-shim` passes only with the shim preloaded, not with an empty file or nothing. `TestShimOpen`: `open`/`open64` read a mode only for `O_CREAT` or `O_TMPFILE` (read-only opens and creations both work, with the right modes). `TestShimRace` builds the shim into a program under ThreadSanitizer, with threads handing off sockets while others connect plain ones (it fails with the handed-socket count written non-atomically). `internal/xds` runs `run-envoy.sh` with a check that fails once: Envoy starts only after it passes.

`NETNS=1 test/integration/run.sh` runs the netns job: the node controller with `-netns-upstream`, Envoy (`test/netns`) as uid 101 with no capability (permitted, effective, bounding and ambient all empty, no new privileges) and the shim loaded, a stand-in connector (`test/netnsconnector`, the protocol above from a file of connections), next to four pods' namespaces made with `ip netns add`. The destination, `test/netnsecho`, answers with the address it saw. Pods a and b at once, 200 connections each over IPv4 and 100 over IPv6, on the L4, HTTP and TLS (`orig_dst_tls_netns`) chains: every answer names the pod's own address. Pod c (a link but no connection at the connector) and pod d (a connection but a dangling link) get no upstream on any chain, and the destination never sees the node's address except from the positive control, a connection made from the node's namespace. `run-envoy.sh` starts Envoy with the variable set, no capability and no new privileges, refuses without the shim, and with no connector does not start Envoy at all; in the stack the stand-in connector comes up 5 s after Envoy's container and Envoy waits for it. Killing the connector makes new connections fail (no upstream, never the node's address) until it is back. Every request names listener 18443, and no request goes without it. A connector started with `-listener 18999` refuses every connection. Negative controls: the same Envoy without the shim gets no upstream at all; a static Envoy with `envoy.string` and shared pools hands one pod's connections to the other, and with `envoy.hashable_string` and the same pools it does not.

`internal/accesslog` runs the receiver over a real gRPC transport (bufconn), with `-race`. Each test was run once with the code it checks broken, and failed:

| Rule | Check |
|---|---|
| Touch | HTTP and TCP entries over two messages (the second with no identifier): each server name is touched, a `.invalid` one included, an entry with none is not, and source, chain, failure reasons, bytes and flags are read |
| Bounds | with no worker and a queue of 3, 100 entries: the stream is answered at once (Recv never waits), 97 are dropped and counted, and the 3 queued are touched once the worker runs |
| Message bound | a message over 1 MiB fails its stream; the next stream works |
| Failure fields | a connection entry's original destination (unmapped) and HTTP version, and a request entry's response details, are read |
| Busy vs idle | a real `ads.Minter`: one entry a minute for an hour keeps a name past the 20-minute idle time, and the name next to it with none is released |

`internal/failures` feeds the aggregator access log entries. Each test was run once with the code it checks broken, and failed:

| Rule | Check |
|---|---|
| Buckets | a pinned client's `unknown_ca`, Redis over TLS, an mTLS upstream (as a failure reason and as a reset's details after a TLS 1.3 handshake), a handshake closed with nothing sent, a refused name, and a no-SNI chain (the destination is the host) each land in their kind. Negative controls next to each: a handshake with a request, a protocol error on the plain chain, a plain connect failure, a periodic entry, a close on an L4 chain, and a look-alike name count nothing or a plain `handshake_failed` |
| Repeats | one close with nothing sent is not shown, nor one per other host or pod; the second for the same pod and host shows count 2 |
| Reset after requests | an HTTP/1.1 connection closing with `Connection reset by peer` counts nothing, and the last handshake reason stays `UNKNOWN_CA` (broken: counted as `handshake_failed`) |
| Singles take no slot | with 4 slots per pod, 40 single closes leave a `handshake_failed` pair in the report with nothing evicted and 8 waiting at the waiting cap; the newest repeats and shows, the oldest was pushed out and starts over (broken: singles stored as pairs, or no waiting cap) |
| Pods that left | after a snapshot without it-pod, its pairs and waiting closes go and other-pod's stays (broken: no prune) |
| Case, TTL, chains | `API.Example.com` and `api.example.com` are one key and meet the repeat together (broken: no lowercase); a pair seen after its TTL starts over at 1 (broken: the stale count goes on); refusals apply on the SNI chain only, where a client's made-up no-SNI name is `refused_name` (broken: checked on no-SNI chains) |
| Pods | a failure from no known pod is dropped and counted; a pod's IPv6 address is that pod |
| Caps | past the per-pod cap the pod's oldest single goes, past the node's cap the node's; the busy pair stays; evicted counts are dropped and counted (broken: no cap, or evicting the strongest) |
| Flood | 100,000 unique failures plus a busy pair: at most 16 pairs kept, the busy one first, the heap within 1 MiB from 10,000 to 100,000 |
| TTL, bounds | a pair not seen for an hour is forgotten; the report holds at most 64, and no host over 253 characters |

`internal/nodestatus` checks that `Build` (the debug page) shows the current report while the written status keeps the last read (broken: `Build` shows the cached one), and that the failure counts, read every 5 s for a minute, are written once in that minute (the heartbeat) with the first read's counts, and the new counts once the interval passed (broken: reading every tick writes 11 times). `internal/controller` checks that the failure reports get each synced snapshot's pods and none from a half view.

`internal/xds` checks that both connection managers log to `access_log` as `egress_http` with the chain tag and the configured flush interval, that stdout excludes periodic entries, that the redirect listener logs to `access_log` as `egress_conn` with the chain tag and a 16 KiB buffer, and never as `tcp_grpc` (negative control: a `tcp_grpc` listener log fails it), that the health listener logs nothing, and that a flush interval under 1ms is refused while 1ms renders as 1ms (negative control: without the check, 1ns and 999µs are accepted).

`internal/intermediate` runs the client against an `httptest` issuer that signs the way the operator does and serves TLS from a root-signed leaf. Each security check has a negative control: the test case that must fail when that check is removed was run with the check removed, and failed.

| Rule | Check |
|---|---|
| Happy path | the CSR carries a P-256 key, the token and the node; the intermediate is installed, `rootFingerprint` is the root's, and a minted leaf verifies to the root |
| Refusals | 400, 401, 403, 500 and 503 install nothing and back off 2s, 4s, … capped at 5m; success resets the backoff |
| 429 | `Retry-After: 7` is waited out, and no request is sent before it ends; a missing one backs off; a huge one is capped; repeated 429s with `Retry-After: 1` still back off |
| Refused answers | a wrong key, a non-CA, path length 1 or none, no cert-sign usage, a wrong `rootFingerprint`, a root not in the bundle, a certificate not signed by the root, and an expired one are each refused by their own check; the same issuer untampered is accepted |
| Untrusted issuer | an issuer the bundle does not trust, or one served through an intermediate, never receives the token |
| Half life | no request before 12 hours, a renewal at 12 hours; the jitter stays within 45–55% |
| Keep the current one | while renewals fail, the intermediate is kept and `canDecrypt` stays true until less than one leaf lifetime is left |
| Token | re-read on every request; an empty file sends nothing |
| Rotation | an open window does not renew; `currentRoot` moving on, `windowEnds` passing, an emergency and the root leaving the bundle each renew early, once; an issuer still on the old root is asked once, not in a loop |
| Key on disk | after three renewals no file in the temp dirs holds the key in any encoding; each renewal uses a new key. Control: a written key is found |

`internal/captureconfig` runs the download against an `httptest` report receiver and the processor's reload against files in a temp dir, with `-race` in CI. Each test was run once with the code it checks broken, and failed.

| Rule | Check |
|---|---|
| The request | path, `customerGUID`, `clusterName` and `X-API-KEY`; the secret's account wins over the cloud config's, which is the fallback; a rotated key is sent on the next download; no account is an error |
| HTTPS only | `https` and loopback `http` are accepted; `http` to any other host, other schemes and a URL with no host are refused, before any request |
| Errors hide the query | a refused connection's error and `last_error` name the endpoint and hold no `customerGUID`, account or cluster name |
| Retry before the first success | with a one-hour interval, failed downloads are retried within milliseconds (`Retry`), and after the first success nothing is fetched until the interval; over 100 failures in a row Run's waits stay between `Retry` and the interval, and `backoff` stays bounded over 200 for intervals up to 2^62 ns; a download cut short by shutdown logs no warning |
| No redirects | a 302 to another server is an error and that server never gets the key |
| Keep the last good config | after a good download, a 503, a 404, a timeout (bounded by the per-download timeout), a body over 1 MiB, a bad level, `protocolVersion` 2.0, a non-JSON body and a `null` body each leave the file unchanged and are counted with a last error |
| Lenient parse | unknown fields at the top and inside rules are ignored; `enabled:false` or missing records nothing, even with a level the gateway does not know; with `enabled:true` a bad value is refused (`pkg/capture`) |
| Applied once | the same config three times, reordered and with extra fields, is written once; a change is written as a new file and no temp file is left; an unchanged config is written again when the file was removed |
| The read cap | a body near 1 MiB full of `<`, `>` and `&` is written unescaped and the processor loads it; a config that encodes over 1 MiB is not written |
| The processor's reload | a missing file records nothing and is not an error at start, a bad one is; a file that appears is loaded; a bad file keeps the policy and is counted; a change swaps it; the same config again does not; a removed file keeps the policy; a missing file is warned about again once per `MissingWarn`, not on every check |
| Atomic writes | a reader that keeps parsing the file while it is rewritten never sees part of one |
| Reload race | eight goroutines begin and record transactions while the policy is swapped every millisecond; each transaction records as its own level says |

`internal/xds/routes_test.go` and `internal/controller` cover the body mode per route. Each test's negative control is named:

| Rule | Check |
|---|---|
| Golden routes | a matrix: no capture config, empty, default `full`, mixed rules, a rule matching everything, a policy model rule with hosts and without (`testdata/routes.golden.json`) |
| First match | 400 random configs: every request is streamed exactly when `capture.Policy.Level` says `full` (or its `:authority` is an IPv6 literal). Negative controls: the test fails with the subdomain match removed, with the trailing-dot form removed, and with the IPv6 route removed |
| Envoy's precedence would differ | `hostPrefix: api.` full before `host: api.example.com` headers streams `api.example.com`. Negative control: the same rules in Envoy's domain precedence do not, and the check counts mismatches |
| Identity only where streamed | every route either asks for identity or is headers-only, never both or neither, and no route configuration adds headers to all routes. Negative control: the matrix holds both kinds |
| Policy rules that read the body | a model rule on a host or pattern streams that host only; with no host, everything; an account rule and a model in an exception stream too. Negative controls: a provider rule and a host rule stream nothing |
| MCP routes | MCP-shaped requests stream on any host; an `mcp.method` rule streams its hosts and servers, and one with neither streams everything; an `mcp.server`, in a target or an exception, streams its server. Under MCP confinement (`default.mcp` deny or audit, `destClass: mcp`, an `mcp` part, in a rule or an exception) a POST whose `content-type` mentions JSON, or has none, streams on any host. Negative controls: no policy, `default.mcp: allow` with a host rule, and a model rule build no such route; a `text/plain` POST and a JSON GET stay headers-only |
| Policy hosts | every host the evaluator matches an entry against streams (the evaluator itself decides). Negative control: the routes do not stream everything |
| Long hosts | a 253-character host is built, a 254-character one is not |
| Untranslatable policy hosts | a 240-`*` pattern, `*` and an IPv6 literal stream every route. Negative control: a plain name streams its host only. Two trailing dots on a pattern host stream (with the second dot form removed, the evaluator check fails) |
| `-stream-all-bodies` | one streamed route and its upgrade twin. Negative control: without it, level `none` streams no ordinary host |
| Upgrades | 200 random configs: on the TLS chain an `upgrade` request goes to `orig_dst_tls_h1` with the body mode the same request without it gets, which goes to `orig_dst_tls`; on the plain chain both go to `orig_dst`; a streamed upgrade, on either chain, reaches the observer with the main filter headers-only and marked; no other route turns the observer on; a `-tls-cluster` mock's upgrades stay on it. Negative control: without the plain chain's twins a streamed upgrade there misses the observer |
| The observer only watches | each connection manager has the main `ext_proc` (fail closed, not observability mode) then the observer (off by default, observability mode, fail open, `STREAMED` bodies, the same processor), and its `deferred_close_timeout` is the processor's `extproc.ObserverCloseTimeout` |
| Regexes fit | a 254-character host and a 120-star pattern are not rendered; an unexpressible `full` rule and policy host stream everything, an unexpressible `headers` rule leaves the default. Negative control: every regex in the golden matrix fits, a 400-wildcard regex does not, and with the size check removed the test fails |
| Refused routes | a route set the fake ADS reports refused is replaced by one stream-all route, counted. Negative control: accepted routes are used as built. The ADS server reports exactly the refused set and kicks (negative control: another set is not refused) |
| Route failures | a failing route push still sets the listeners. Negative control: no reconcile counts as completed |
| Push order | routes and listeners changed between a pass's route push and its listener push (forced by a test hook): the routes still go out first, 200 of 200 runs under `-race`. Negative control: with each kind read on its own, 20 of 20 runs push the listener first |
| Partial route reconnect | a reconnect holding only `egress_tls` is not acked until `egress_http` is sent and acked. Negative control: holding both is acked with nothing sent; without the guard the test fails |
| Long wildcard policy hosts | a 252-character, 120-star pattern fits and matches with zero to two trailing dots and a port, not three. Negative control: the same pattern written twice (once per dot form) does not fit |
| `gateway.headers_only` in C7 | a denied and a shed headers-only record carry it. Negative control: a streamed record does not |
| The processor's bodies | `per-route` from the processor makes routes per route, no answer keeps it, `all` streams everything again; the health body says `per-route` or `all` (negative control: `all` is the default) |
| The loop | routes follow the capture config and the node's policies; a burst of changes in one settle window is built once. Negative control: changes further apart are built apart |
| The processor | a request whose `protocol_config` says `NONE` is decided at its headers, and `Classify` reads the unsent-body error (negative control: with no body it reads a plain end). Negative control: one that says `FULL_DUPLEX_STREAMED` waits for its body (and with the fix removed the first case is not decided at the headers) |
| The node view | the http sections of the policies on the node, in name order. Negative controls: a policy for a pod on another node and one in mode `off` are left out. A policy with no `http` section brings its pod in audit mode and adds no section; a pod on the host network stays out. A pod is enforced when any applying policy is in enforce mode or has an enforce-mode deny rule; an enforce policy with no `http` section, an enforce rule in a policy in mode `off`, or an enforce allow rule, does not count |
| Modes in the listener | with the module, each pod's L4 traffic goes to the chain of its mode, an address listed in both modes is enforced, and a mode change leaves every chain equal (only the matcher changes) |
| Dual stack | both listeners bind `[::]` with `ipv4_compat`, or `0.0.0.0` with `IPv4Only`; a pod listed as `::ffff:a.b.c.d` gives the same listener as `a.b.c.d` and no mapped key; IPv6 pods get their chains in RFC 5952 spelling; a dual-stack pod's mode change moves both addresses in the matcher only; the health listener takes IPv6 node addresses and `::1`. Negative controls: with the unmapping removed, with `::1` removed and with `0.0.0.0` bound, each test fails |

`internal/extproc` checks that a policy swapped between a transaction's headers and its body leaves that transaction recorded in full, and that the next transaction uses the new policy.

`test/integration/run.sh` (CI job "Integration (Envoy v1.40.2)") runs the node controller image, Envoy at the pinned version, a test build of the processor and a mock provider. There is no API server and no redirect: the node is `test/integration/node.yaml`, and `test/origdst` supplies each connection's original destination (the mock's TLS port for one client, its plain HTTP port for another). Decrypted TLS requests go to the mock's cluster (`-tls-cluster`). Leaves live 40 seconds, the handshake bound is 3 seconds and the cap is 24, so the rules show within one run. `test/rawconn` sends a hand-built ClientHello with any SNI, since Go's TLS client never sends an IP literal.

| Rule | Check |
|---|---|
| Any SNI is decrypted | a call to a random `*.example.org` name verifies against the gateway root only, completes, and the minted count grows |
| Refusals fail fast | a `.invalid` name, an IP-literal SNI and, with the stock inspectors, a ClientHello with no SNI each fail the handshake in under 1.5 s and are counted. Negative control: the same probe with a plain name gets a ServerHello |
| A hung leaf is bounded | with the node controller paused, a new name's handshake ends after the 3 s `transport_socket_connect_timeout` |
| Plain HTTP | a request from the second client goes through the `http` chain to the mock's HTTP port, and the processor records it |
| L4 | bytes that are neither TLS nor HTTP go through the `l4` chain (with the module, the pod's mode chain) to the original destination, and so does a client that sends nothing before the listener filter timeout; a connection with no recorded destination is not forwarded |
| Late bytes (module) | see "Integration" under the `late_bytes` filter in `docs/features/envoy-modules.md`: server-first learning, STARTTLS, late TLS and HTTP in audit and enforce, and a mode change that drains nothing |
| Unknown sources get nothing | a client address that is no selected pod's is reset, on both listeners |
| Leaves are renewed in place | past the first leaves' expiry a call still verifies, and `decryptValidUntil` has moved |
| A restart keeps Envoy's names | a node-controller-only restart with a connection open: the connection still answers, and the names Envoy held are adopted with no handshake |
| Each health path has its own process | stopping the processor or the node controller fails that path only; with the node controller down a cached name still works |
| No listener without the node controller | an Envoy started while it is down refuses connections on the health port |
| The root can change | with a new root the fingerprint changes and a client trusting only the new root verifies |
| The cap | past 24 cached names a new name is refused and counted, and a cached name still works |
| The heap limit | Envoy runs through `run-envoy.sh` with a 1 GiB container limit, and logs a heap limit of 80% of it |
| Envoy overloaded | Envoy restarted with `ENVOY_MAX_HEAP_BYTES=1048576`: `stop_accepting_requests` is active, all three health paths answer 200, a request gets `503 envoy overloaded`, and the node status says overloaded. Back on the shipped bootstrap it says not overloaded. Negative control: without `bypass_overload_manager` on the health listener, `/healthz/envoy` fails and the run stops there |
| A route change drains nothing | a 10 s SSE stream is open while the capture config changes: RDS `update_success` rises while the stream is still open, `listener_modified` and `listener_in_place_updated` do not, and the stream completes. Negative control: the same stream while the TLS chain changes (node controller restarted with `-tls-connect-timeout 4s`) is cut, and `listener_in_place_updated` rises |
| Headers-only routes | a plain request to a host no rule names reaches the processor with no body (`headers_only`, `request_bytes` 0, `response_chunks` 0), and the upstream gets the client's `accept-encoding: gzip`. Negative control: `api.anthropic.com`, streamed by the first rule, reaches it with its body and SSE events, and the upstream gets `identity` |
| A capped request on a headers-only route | with every route headers-only and `-max-node-requests=1`, a second inference request while a slow one streams gets the 529, and the slow one's record ends `headers_only` once its response ends. Negative control: with response trailers skipped (the first version of this route), measured on 1.40.2, the slow request's record ended about 1 s in (`stream_error`) and the second request got 200 |
| The processor declares its bodies | `processor-it -per-route-bodies`: the node controller's `/stats` shows `processor_bodies: per-route` before the route checks |
| Slow header answers | with the processor answering request headers after 1 s (`-fault-delay-request-headers`), a headers-only request gets `200`. Negative control: without `message_timeout` it got `504` (measured before the setting was added) |
| First match in Envoy | `hostPrefix: api.` full before `host: api.anthropic.com` headers: Envoy streams `api.anthropic.com` (the negative control above) |
| A 253-character rule host | Envoy accepts the routes (no route NACK) |
| The access log | after the first TLS call the node controller's `access_log` counters show touched entries and none dropped |
| Failure reports | with the debug page's report: curl trusting only its own bundle (a pinned client) twice over TLS 1.3 gives `handshake_failed` 2 for it-pod and the host (OpenSSL sends that alert in the clear, so Envoy's reason is a bad record MAC), and a third time over TLS 1.2 gives 3 with `TLSV1_ALERT_UNKNOWN_CA` as the last reason, while curl trusting the gateway's CA counts nothing; Redis bytes over TLS get 400 and `not_http_over_tls`, while HTTP on the same chain counts nothing; a stream reset by the client mid-response (tlsclient `--reset`, SO_LINGER 0) counts nothing and leaves `UNKNOWN_CA` the last reason; a handshake closed with nothing sent shows only the second time, as `closed_without_request` 2, and both closes touched their name; a `.invalid` name (sent in mixed case) is `refused_name` under its lowercase name, while a look-alike and an in-cluster name the stand-in intermediate's constraints allow both work and count nothing |
| Failure flood | 10,000 handshakes for unique `.invalid` names: at most 64 pairs kept and 16 for the pod, the rest evicted and dropped, the node controller's heap within 32 MiB, and the pinned client's count-3 pair kept |
| Log with the node controller down | 3,000 failed handshakes on a cached name with the node controller stopped: Envoy hands each flush to a stream that fails to connect and is dropped (`cluster.access_log.upstream_rq_pending_failure_eject` rises), and `server.memory_allocated` stays within 8 MiB (measured: +0); once it is back, the next failure is reported |
| Log with an old bootstrap | Envoy restarted on the bootstrap without the `access_log` cluster: after a warm-up round of 1,000 failed handshakes, 3,000 more raise `access_logs.grpc_access_log.logs_dropped` by at least 2,900 and move `server.memory_allocated` by under 1 MiB. Negative control, with the listener's log made `tcp_grpc`: nothing is dropped and Envoy's memory grows about 6 MB per 3,000 connections, round after round (12.1, 18.1, 24.2, 30.2 MB); with `http_grpc` it stayed at 11.17 MB over 9,000 entries |
| mTLS upstream | with `-tls-cluster orig_dst_tls`, nosni-pod-a's request to the mock's `:8443`, which wants a client certificate, gets 503 and `upstream_tls_failed`; it-pod's to `:443` gets the mock's 404 and counts nothing |
| A busy name is kept | with `-idle-after 5s` and sweeps every second: a name whose one connection streams for 10 s stays cached throughout, while a name with one handshake is released. Negative control: with `-access-log-flush-interval 1h` the same stream's name is released mid-stream |
| No SNI, first and later connections | the first ClientHello with no SNI to the mock's TLS address waits for one callout and gets a ServerHello; 20 more get one with no callout (the callout counter does not move). The run prints both times |
| No SNI, the leaf | curl to `https://172.30.0.30/` through the gateway verifies the leaf's IP SAN against the gateway root; the request goes through `nosni-ip-172-30-0-30-p443` to the original destination over TLS, and the record says `no_sni` |
| No SNI, the host rule | a `Host` naming another IP gets 503 (`CERTIFICATE_VERIFY_FAILED` upstream) and is `host_unverified`; a named `Host` the upstream certificate holds gets 200 but stays `host_unverified` with `-nosni-named-host` off. The upstream is the mock with a leaf from a CA Envoy trusts in place of the system bundle |
| No SNI, SNI to the same IP | an SNI call to the same destination stays on `tls`; a ClientHello that sends a made-up name itself is closed |
| No SNI, adding drains nothing | 20 no-SNI connections held open while another destination's chain is added all answer afterwards, and `listener_in_place_updated` rises. The last check of the run is the negative control: a changed chain cuts a live stream |
| No SNI, the cap | with `-nosni-chain-cap 2`, a third destination is closed in under 900 ms, counted, and the existing chains keep working |
| No SNI, a busy chain is kept | with `-nosni-idle-after 3s`, `-nosni-cache 1s` and the access log flushed every second: a chain with a 10 s stream stays throughout, and an idle chain is released. Negative control: with `-access-log-flush-interval 1h` the same stream's chain is released mid-stream |
| IPv6 | the client6 pods are four node.yaml pods' IPv6 addresses on a dual-stack network, dialling Envoy at `[fd30::10]`. Envoy's dynamic listeners bind `[::]` with `ipv4_compat`, and no access log line shows an IPv4 pod in the mapped form (every IPv4 check above ran on that socket). An IPv6 pod's TLS call completes with `orig_dst` `[fd30::30]:443`, learned at `SOL_IPV6`; its plain HTTP goes to `[fd30::30]:8080` and a `Host` of `[fd30::30]:8080` is verified while `[fd30::99]` is not; its L4 bytes are echoed by `[fd30::31]:6379`; the health listener answers it. Negative controls: an IPv6 address that is no pod's is reset on both listeners, one with no `conns` entry is not forwarded, and one whose recorded destination is the listener itself is refused, not looped. With the module: no SNI to `[fd30::30]:443` gets chain `nosni-ip6-fd30--30-p443`, a leaf with that IPv6 SAN, and the upstream's IPv6 SAN is verified (the mock's 404 comes back); a `Host` of `[fd30::99]` gets 503 and is `host_unverified`. A dual-stack pod moving to enforce updates the listener in place with no chain draining, its held IPv6 connection keeps working, and a late request line is reset over IPv6 and IPv4 (in audit, before, the same request passed) |
| Processor limits | with `-max-pod-requests=1`, then `-max-node-requests=1`: a second inference request while a slow one holds the slot gets Anthropic's 529 `overloaded_error` and the slow one completes; the health path stays 200; the node is overloaded for the node limit only; the next request goes through |

Not covered here: the rate limit (the unit tests cover it).

### Node status against a real API server

`test/nodestatus/run.sh` (CI job "Node status writer (real API server)") starts a kind cluster, installs the `SandboxGatewayNodeStatus` CRD from the pinned `kubescape/storage`, and runs the `apiserver`-tagged tests in `internal/nodestatus` with `NODESTATUS_KUBECONFIG` set. The service accounts get a ClusterRole with the rules above, bound to the node controller's account only.

| Behaviour | What the test checks |
|---|---|
| The writer creates and updates the object | as the node controller's account, the first tick creates the object with an owner reference to the Node, and a changed name count updates the status and moves the resource version |
| Other accounts are refused | an account with no binding gets `Forbidden` on create, `UpdateStatus` and `Update`, and the stored status is unchanged |
| The account has no more than it needs | the node controller's account gets `Forbidden` on `Update` of the object itself |

Without the build tag, or without `NODESTATUS_KUBECONFIG`, the tests are not built or are skipped.

### The `accept-encoding: identity` rewrite and SigV4

A client that signs `accept-encoding` would fail the signature check at the provider after the rewrite. Checked on 2026-11-30 against a local TLS mock with dummy credentials, recording `SignedHeaders` for Bedrock runtime calls:

| Client | Calls | `accept-encoding` in `SignedHeaders` |
|---|---|---|
| AWS CLI 2.25.6 | `invoke-model`, `converse` (the CLI has no streaming Bedrock commands) | no; it sends `identity`, unsigned |
| aws-sdk-go-v2 (bedrockruntime) | `InvokeModel`, `InvokeModelWithResponseStream`, `Converse`, `ConverseStream` | no; Go's transport adds `gzip` after signing |
| AWS SDK for JavaScript v3 (client-bedrock-runtime 3.1181.0) | the same four | no; it sends none, and signs `:authority` over HTTP/2 |
| boto3 | not re-run | `botocore` signs every header it holds except `expect`, `transfer-encoding`, `user-agent` and `x-amzn-trace-id`; the HTTP layer adds `accept-encoding` after signing |

All four signers sign any header the application sets before signing, so a client that sets `accept-encoding` itself would be signed. None of the default clients do, so the rewrite stays and the processor does not decompress. The mock does not verify signatures, and nothing here ran against the real service.
