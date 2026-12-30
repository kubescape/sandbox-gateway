---
type: reality
status: active
owner: amirmalka
scope: repo
---

# Processor

The processor is the gateway's Envoy external processor (`ext_proc`). Envoy sends it every decrypted request and response in `FULL_DUPLEX_STREAMED` mode, so the processor sees each body chunk and returns the bytes Envoy forwards. It works out which pod sent the request, hands the request to the evaluator and enforces its verdict, parses the streamed response, and writes one record per transaction.

The program is `pkg/processor.Run(Options)`; `cmd/processor` calls `Main()`, which is `Run` with the provider registry in `pkg/providers` and the logging exporter. The wiring is `internal/app`, the server `internal/extproc`, the rule evaluator `pkg/evaluator` and the capture recorder `pkg/capture`.

## Who sent the request

Identity comes from two tables node-agent pins under `/sys/fs/bpf/kubescape-sandbox/http/` (`internal/conntable`), and from node-agent's workload lookup (`internal/lookup`). Nothing the client sends is used.

1. Envoy passes the downstream remote address as the `source.address` request attribute. That is the pod socket's own address and port. An IPv4 address in its IPv6-mapped form is the same key.
2. `conns`, keyed on that address and port (and, in node-agent's 20-byte layout, this pod's listener port), gives the cgroup, the pid, the binding and the original destination. It is read on every request and never cached by address, because the kernel reuses an address and port for another pod's connection once the first one closes.
3. `bindings`, keyed on the cgroup, gives the pod's fail posture (`allow` or `deny`) and its health-gate state. Its binding id must equal the one in the `conns` entry.
4. `GET /v1/workload?cgroup=<id>` on `/run/kubescape-sandbox/lookup.sock` names the namespace, pod, container, controller and the policy objects that cover the pod.

The kernel tables decide the binding. The binding id on the record is the one in `conns`, and it must equal the one in `bindings` (otherwise `binding_mismatch`, below); the posture and the gate come from that same `bindings` entry. The lookup only names the workload, and its answer is used only when its `bindingId` is that same binding. When it names another binding, because node-agent's view or the cache lags a rebinding, the request is not refused, but none of the lookup's fields go on the record: it carries the kernel half of the identity and a `lookup_error` that starts with `binding_mismatch`.

A request is refused with a 403 from the processor, before anything reaches the provider, when:

| `reject_reason` | Cause |
|---|---|
| `no_source_address` | Envoy sent no usable `source.address` |
| `no_connection_entry` | the connection is not in `conns` |
| `not_bound` | the cgroup has no `bindings` entry |
| `binding_mismatch` | the binding id in the `conns` entry differs from the one in the cgroup's `bindings` entry, so the connection was made under another binding |
| `connection_table_error` | reading a map failed |
| `no_connection_table` | the processor has no tables (a build or wiring error) |

A PROXY protocol identity that arrives in the `kubescape.sandbox.attribution` metadata is never used. The record notes it as `ppv2_ignored`.

When node-agent's socket does not answer, the last answer for that cgroup is served from a cache, and the record carries `lookup_failing_since`. With no cached answer the record carries `lookup_error` and only the kernel half of the identity. Neither case is refused. Nor is a cgroup node-agent answers is not bound while its `bindings` entry is there (node-agent restarting, or an unbind under way): the kernel tables decide, so the record carries `lookup_error` (`not_bound: ...`) and the pod's posture decides, as with nothing cached: an `allow` pod passes, degraded, and, when an evaluator is configured, a `deny` pod is blocked with `framework.no-cached-policy` (without one, both pass degraded).

The lookup runs while the request headers wait, so it is kept short. One request per cgroup is in flight at a time; while it is, other requests for that cgroup get the cached answer at once. After a failed request the cgroup is not asked about again for one second, counted from when the failure came back (a request can take up to the two-second client timeout to fail). A request the client abandoned does not count as a failure.

The pod's namespace, pod name, container, binding id, fail posture and original destination are also written to the `kubescape.sandbox.audit` metadata, so Envoy's access log shows them.

### What the Envoy config must do

The identity is only as good as `source.address`, so the listener must report the socket's own address. The connection manager the node controller serves on both HTTP chains (`internal/xds/templates/hcm.yaml`) does two things for that, and a config that drops either lets a pod be taken for another pod:

- It has no `proxy_protocol` listener filter. That filter replaces the remote address with the one in the PROXY header, which the pod writes.
- The HTTP connection manager sets `use_remote_address: true`. Without it Envoy takes the remote address from an `X-Forwarded-For` header.

`test/integration/run.sh` sends both a forged `X-Forwarded-For` header and a PROXY protocol line and fails if the processor sees the forged address.

The proof of concept's explicit-proxy listener (port 3128) is gone from the gateway's Envoy config. A connection that arrived through it had no socket address to look up and no `conns` entry, so the processor refused every request on it with `no_source_address`.

### Request position

The verdict record's join key ends in `request_position`. The C7 contract defines it as the HTTP/2 stream id, or the request's ordinal on an HTTP/1.1 connection. The processor sends neither, so the record has no `request_position`, and the backend uses the contract's fallback join: the connection plus method, path and a time window. The record keeps the method and path (as `gateway.method` and `gateway.path`) and its timestamp for that join.

We checked the stream id against Envoy v1.40.2, with an ext_proc server that printed every attribute it received. The client opened three HTTP/2 streams on one connection, then sent three HTTP/1.1 requests on another. Envoy has no stream id attribute and drops unknown attribute names without a word. The `%STREAM_ID%` access-log field is Envoy's own id for the stream, not the HTTP/2 one. The three HTTP/2 streams reached the processor in the order a, c, b, so a count of them gives the order they reached the processor, not the order the client opened them.

The HTTP/1.1 ordinal looks easy, since `connection.id` arrives with every request and the requests on a connection run one after another. But a count is only right if the processor saw the connection's first request, and nothing Envoy sends says so: there is no connection start time and no request count per connection. After a processor restart, a connection that was already open looks like a new one, and the next request would be numbered 1. A wrong position that looks valid would join a verdict to another request's capture, which is worse than no position.

### Map layout

Integers are in host byte order. Addresses are 16 bytes, IPv4 in its IPv6-mapped form. The structs use natural C alignment:

| Map | Key | Value |
|---|---|---|
| `conns` | address (16), port `u16`: 18 bytes; or address (16), port `u16`, listener port `u16`: 20 bytes | cgroup `u64`, pid `u32`, binding `u32`, original destination address (16) and port `u16`, padded to 40 bytes |
| `bindings` | cgroup `u64`: 8 bytes | binding `u32`, posture `u8` (0 allow, 1 deny), gate `u8` (0 redirecting, 1 failing open, 2 recovering), padded to 8 bytes |

The processor opens both maps read-only at start and exits if either is missing or has another key or value size. It needs `CAP_BPF` and the bpffs mount. A `conns` map with either key size is read; the lookup key is encoded for the map that is open.

The listener port in the 20-byte key is the gateway listener the pod connected to: during a blue/green handoff a pod can have connections from one source port to both `18443` and `18445`. Envoy's `destination.address` is the original destination, not the listener, so the processor takes its own listener port from the pod's ports file (`-ports-file`, written by `drainctl color`, reread every 5 seconds), or from `-listener-port` while there is no file. A configured ports file that is missing or unreadable at start stops the processor (as it stops the node controller): a wrong listener could read another connection's entry. After start, a reload that fails keeps the last known port.

node-agent drops pins whose layout changed and pins new maps, while the processor still holds the old ones. At most once a second, a lookup opens both pins again and compares the kernel map ids. When either changed, the processor moves to the new maps, logs `connection tables pinned again` and counts it (`connTableRepins` on the debug server's `/stats`). A missing pin (node-agent between dropping and pinning) keeps the open maps. A new map with a layout the processor cannot read is never read: every lookup fails with `connection_table_error` until a readable map is pinned.

### Upgrading to the 20-byte key

The listener port joins the `conns` key in two releases:

1. Prerequisite: this processor, which reads both layouts and follows a re-pinned map, on every cluster, with the same ports file as the node controller in handoff pods (the chart passes `-ports-file` there). Only once it is everywhere:
2. A later node-agent release that pins `conns` with the 20-byte key. Installing it while an older processor still runs fails redirected requests (`no_connection_entry` on lookups of the dropped map; an older processor that restarts exits because it refuses the new layout) until the processor is upgraded.

After step 1 is everywhere, node-agent and the gateway DaemonSets can roll out in either order.

## The evaluator

The processor decides nothing itself. An evaluator does, through the interface in `pkg/plugin` (contract C6): `Classify` names the provider and model from the host, the path and the body; `Evaluate` returns a verdict; `DenyResponse` and `StreamError` give the provider-shaped answers for a blocked request and for a stream ended by the watchdog.

The processor uses the rule evaluator in `pkg/evaluator` (see "Rule evaluator") when the build passes a provider registry in `Options.Registry`. A build may replace it by registering another evaluator with `plugin.Register` from an `init` function. A build with neither has no evaluator: it passes every request, nothing is held, classified or evaluated, and the start-up log, `/stats` and the health path report `"evaluator":"unavailable"`.

With an evaluator, one request goes like this:

1. At the request headers the processor starts `Classify` with the read end of a pipe. A request with no body, and a WebSocket upgrade, get an empty body and are decided at the headers; WebSocket frames are never fed to the evaluator.
2. Each body chunk is written to the pipe and forwarded one chunk behind, so the newest chunk waits for the verdict. A blocked request therefore never reaches the provider whole.
3. At the end of the body, or at the trailers, the pipe is closed, `Classify` returns, and `Evaluate` gets the `Request`: the workload (with the fail posture from the `bindings` table and the policy references from the lookup), host, method, path, headers, model, the cached policy sections and whether the decision is degraded (see "Policies and degraded decisions").
4. A verdict of `deny` in `enforce` mode blocks the request with the evaluator's `DenyResponse`. A `deny` in `audit` mode passes and the record has `would_deny`. Anything else passes and the held chunk is released.

### MCP requests

An MCP request over streamable HTTP reaches `Evaluate` with `Request.MCP` set. The processor reads it as it streams (`pkg/jsonrpc`, constant memory): each JSON-RPC message's `method`, `id` and `params.name`, with the `MCP-Protocol-Version` header and whether an `Mcp-Session-Id` was sent. A request is MCP when it carries an MCP header (`MCP-Protocol-Version`, `Mcp-Session-Id` or a non-empty `Mcp-Method`), when it is a POST whose `Accept` lists both `application/json` and `text/event-stream` (as every streamable HTTP client sends), or when its body is JSON-RPC: a message with a `method`, or with `"jsonrpc": "2.0"`. A JSON body the scanner cannot read as UTF-8 also makes a request MCP, marked `Unreadable`, with no header at all: a content coding it cannot undo, a charset it cannot read, or a body in UTF-16 or UTF-32 (a wide byte order mark, `00 00 FE FF` included, or NULs around a JSON start in the first four bytes), when some `Content-Type` value mentions JSON or there is none. Some servers decode those (Python's `json.loads` detects UTF-16), so without this a client could hide a `tools/call` from an `mcp.method` deny by skipping the headers. A body in `gzip`, `x-gzip` or `deflate` (zlib) is decoded on a goroutine of its own as it streams, up to 4 MiB, and the decoded bytes are read as any body. Decoding stops as soon as the scanner can learn nothing more (the body is not JSON, or data follows the message), so a large body that is not JSON-RPC costs no full decode. Any other coding, more than one, a decode that fails, data after the compressed stream, or a body that decodes to more than 4 MiB is unreadable. A charset is read as UTF-8 when it is UTF-8. `utf8` is UTF-8 too. An ASCII-compatible one (`us-ascii`, `latin1`, `iso-8859-*`, `windows-125*`, `cp125*`, `koi8-r`, `koi8-u` and a few aliases) is read as is while the decoded body is 7-bit with no NUL, so an ordinary JSON API that declares `us-ascii` is not taken for MCP; one byte over `0x7f` or a NUL makes it unreadable. Any other charset (UTF-7, UTF-16, UTF-32, ISO-2022, one that is not listed, or one that does not parse) is unreadable. The cost: under MCP confinement every JSON POST on the node streams its body and loses response compression (the route asks for `accept-encoding: identity`, see the node controller doc), and a JSON body with a coding the processor cannot decode (`br`, `zstd`) or a charset it cannot read is unreadable MCP, so a confining policy can block it. `initialize` has no MCP header yet, so the `Accept` header or the body decides; a GET that opens the server's event stream has no body, so the headers do. Any other request has `MCP` nil. A batch lists up to 64 messages; later ones still count toward the request being MCP, and the request is marked `Truncated`. A repeated key takes its last value, as decoders read it, even when that value is null, an object or an array, and a leading byte order mark is skipped, so neither can hide a call. Keys match in any case, as Go's decoder reads them, and a routing key (`method`, `id`, `jsonrpc`, `params`, `params.name`) sent twice in different cases, which decoders read differently, marks its call `Unreadable`. A method, id or tool over 256 bytes is dropped rather than cut, and its call is marked `Unreadable`. Only string and number ids are kept. Nesting below `params` costs a counter, not memory, and a key longer than 44 bytes, which no routing key can be even fully escaped, is not decoded. The request is marked `Unreadable` when what the server will run is not known: the body has a content coding or a charset it cannot read (above), is cut short, is followed by more data, is not JSON-RPC, or is not sent on a headers-only route; a call is `Unreadable`; or an `Mcp-Method` header (any of its values) differs from the body's methods. A `Truncated` batch is not marked `Unreadable`; an evaluator should treat the messages it did not get as unknown. The class is fixed once `Classify` returns: a request that carries a model is a model request whatever its headers, and so is a request to a host the provider registry names unless its body is JSON-RPC. MCP headers and the `Accept` signal are the client's to write, so on a provider host they alone would move a call with no top-level `model` (`POST /v1/batches`, `/v1/threads/runs`, `/v1/messages/batches`), or a body-less `GET` or `DELETE` (`/v1/files/<id>`), from the model rules to the `mcp` default. `Evaluate`, the deny and the record all see such a request with `MCP` nil. The evaluator also ignores `MCP` when `HasModel` is set. When `Classify` never returns, the deny is `DenyResponse` and the record has no MCP part.

`Request.MCP.EventStream` is set when the client's `Accept` lists `text/event-stream` and none of `application/json`, `application/*` or `*/*`, so an answer must be an event stream. To block an MCP request the processor calls the evaluator's `MCPDenyResponse` when it implements `plugin.MCPDenier`, so the answer can be a JSON-RPC error with the request's `id` that the client matches to its call. An evaluator without it blocks MCP requests with `DenyResponse`. MCP over WebSocket is not parsed this way; its frames only add to the WebSocket counts.

Every call into the evaluator is bounded, because Go cannot stop a function that ignores its context:

- Each call runs in its own goroutine and holds one of `-max-evaluator-calls` slots until it returns. A call past its deadline keeps its slot and counts as stuck; `/stats` shows `stuckEvaluatorCalls`.
- `Classify`, each write of a body chunk to it, and `Evaluate` get `-chunk-budget` each. `DenyResponse` and `StreamError` get 200 ms. The context `Evaluate` gets ends at its budget, so an evaluator that honours it gives the slot back in time. The same deadline decides whether its answer counts: a verdict that comes back after it is refused, and the request gets the timeout denial.
- A `Classify` still running when a body write times out counts as stuck until it returns.
- When `Classify` or `Evaluate` stalls, panics, or `Evaluate` finds no slot, the request is refused with `DenyResponse`, rule `framework.evaluator-timeout`.
- When `DenyResponse` itself finds no slot, stalls or panics, the processor sends its own 403, `{"error":{"type":"gateway_error","message":"request blocked by the gateway"}}`. A deny verdict stands even then, on any pod.
- When no slot is free to start `Classify`, the request cannot begin evaluation and the pod's fail posture decides: an `allow` pod passes, a `deny` pod gets the processor's 403 with rule `framework.evaluator-saturated`. Both records are `degraded`.
- On every way a transaction ends (verdict, timeout, client reset, stream error), the pipe is closed, which unblocks `Classify` and any writer.

The watchdog ends a response whose chunk takes longer than `-chunk-budget` with the evaluator's `StreamError` frame and end of stream; a response that is not SSE or an AWS event stream gets no frame. With no evaluator, or a `StreamError` that cannot answer in 200 ms, the stream ends with no frame.

The record carries `provider`, `model`, `model_unreadable`, `host_unverified`, `no_sni`, the `verdict` (action, mode, rule, origin, policy uid and revision), `would_deny`, `degraded` and `evaluator_error`, which says which call failed and how. The access log shows `rule_id`, `action`, `mode`, `would_deny`, `degraded`, `model` and `host_unverified`.

## Rule evaluator

`pkg/evaluator` judges a request against the `http` sections of every object that covers the pod, unmerged as the policy source gives them:

1. Objects whose `spec.mode` is `"off"`, and objects with no `http` section, decide nothing; with only those, the verdict is empty and the request passes. `"off"` is the kill switch.
2. A deny rule that matches and whose own `except` list does not lift it wins. Across objects an enforce deny beats an audit deny, then the first found. No allow, from any object, cancels a deny. The most limiting verdict wins, so an audit deny with no matching allow gives way to an enforce default deny from another object.
3. Otherwise the first matching allow, which beats every default. Allows are a union across objects, as in the kernel sections: an allow in an audit-mode object lifts an enforce-mode object's default deny, and an audit deny that also matches then stands over that default.
4. Otherwise the section default for the traffic class: `mcp` for an MCP request (`Request.MCP` set; on a model provider's host only a JSON-RPC body or no body, see "MCP requests"), `llm` for a model provider endpoint, `other` for the rest. Across objects the most limiting default wins: an enforce deny, then an audit deny, then `audit`, then `allow`. `audit` and `allow` both pass. The rule is `default/<class>`.

A rule's mode is its own `mode`, else `spec.mode` (audit when unset). A default's mode is its class in `defaultMode` (`llm`, `mcp` or `other`), else `spec.mode`. Thus an `other: deny` default with `defaultMode: {other: enforce}` blocks under an audit `spec.mode`. A deny in audit mode passes with `would_deny`.

A target's predicates are ANDed and the entries of each list ORed. A target with no predicate the gateway knows matches nothing, so an exception like that lifts nothing and a rule like that never widens.

| Predicate | Matches |
|---|---|
| `host` | a name, or a pattern: a leading `*.` is one or more labels, any other `*` stays within its label, and the last two labels are literal. Port, trailing dot and case are ignored |
| `destClass` | `modelProvider`: a request that is not MCP to a host the provider registry names as a model inference endpoint. `mcp`: an MCP request |
| `llm.provider` | the registry's provider slug for the host |
| `llm.region` | the host's region, `*` globs allowed. Applies only to a regional endpoint, so it is skipped on a provider with no regions |
| `llm.account` | the account a model id names, such as the account of a Bedrock model ARN. Applies only to an account-scoped provider and a request that carries a model, so it is skipped on Anthropic and on a Bedrock model listing |
| `llm.model` | any spelling the registry gives for the model, `*` globs allowed. Applies only to a request that carries a model |
| `mcp.server` | the host of an MCP request, matched as `host` is |
| `mcp.method` | the JSON-RPC methods of an MCP request's calls, exact and case-sensitive. A request with no body runs no method: an allow or an exception skips the part, a deny does not match |
| `method` | the request method. A deny also matches it in another case (`post`); an allow or an exception needs the exact case |
| `path` | the path (see below). A trailing `/*` is one or more segments below the prefix, not the prefix itself, as `*.example.com` is not `example.com`: a deny meant to cover `/admin` too lists both, `["/admin", "/admin/*"]`. Any other `*` stays within its segment |
| `headers` | any listed header: `name` in any case, and a value matching one of its `value` patterns (`*` matches any run, so `["*"]` is presence). `host` reads the request's authority and, like the `host` predicate, satisfies only a deny when the host is unverified. A deny matches when any instance of the header, or any comma-separated element of one, matches, ignoring case; an allow or an exception only when every instance matches in exact case |

MCP and model traffic never match each other's rules: `llm` parts and `destClass: modelProvider` do not match an MCP request, and `mcp` parts and `destClass: mcp` match nothing else. The processor decides the class (see "MCP requests"), so an MCP header on a model call does not take it out of the model rules.

`mcp.method` reads a batch by the rule's action: a deny matches when any call's method is listed, an allow or an exception only when every call's is. Responses to the server's requests carry no method and are skipped; a body of responses alone matches no method list. When the methods are not known (the request or a call is `Unreadable`, or the batch is `Truncated`), `mcp.method` satisfies a deny and nothing else, as an unknown model does. A request with no body (a GET that opens the server's event stream, a DELETE that ends the session) has no method. In an allow or an exception `mcp.method` then does not apply, and `mcp.server` alone decides. A deny with `mcp.method` does not match it, so a method deny scoped to a server leaves that server's stream open and session close alone. The compiler's shape for `approvedMcpServers` is a deny on `destClass: [mcp]` in enforce or audit with an exception per approved `mcp.server`, plus an allow on the same servers so they pass the `mcp: deny` default; a server no rule names falls to that default (`default/mcp`).

`path` reads `:path` without its query, decoded once, with `.` and `..` resolved (never above the root) and trailing slashes dropped; patterns are read the same way, so `/monthly%20report` and `/monthly report` are one pattern (the CRD refuses `%` in a pattern, so it is written decoded) and a pattern that cannot be decoded matches nothing. Servers read some spellings differently, so each gives a reading both ways: `//` merged or not, `%2F` as a slash or not, `\` and `%5C` as a slash or not, and `;` parameters stripped from each segment or not. A deny matches when any reading does, ignoring case, so `//login`, `/x/../login`, `/x%2F..%2Flogin`, `/login;a=b` and `/LOGIN` all match a `/login` deny. An allow or an exception needs every reading in exact case, so `/public/..;/admin` does not pass a `/public/*` allow. A path that cannot be read (not starting with `/`, bad percent-encoding, a control byte, or `%25`, which some servers decode twice) satisfies a deny and never an allow or an exception, as an unknown model does.

An `llm` target none of whose parts applies matches nothing. So a request to a model provider with no model, such as a model listing, is judged on provider and region: an exception `{provider: [anthropic], model: ["claude-*"]}` lifts a deny for `GET /v1/models` on `api.anthropic.com`, and a deny on `{model: [...]}` alone does not apply to it.

A model that is present but cannot be read is not the same as no model. Its model is unknown: a body in a content coding or charset the processor cannot read (see `Classify` below), a body that is not JSON or fails to read, or a `model` that is not a string or is longer than 512 bytes. An unknown model never satisfies the `model` part of an exception or an allow, so a deny with an except `{provider, model}` still blocks it, while a deny on `{model: [...]}` does match it. On an account-scoped provider, a model that names no account, or an unknown model, has an unknown account, which follows the same rule for `account`. A model the path carries (Bedrock) is read from the path whatever the body holds. The record marks an unknown model with `model_unreadable`.

The `Host` header is the client's to write, so the processor checks it against the connection before the evaluator sees it. On the TLS chain (`connection.requested_server_name` set) `Host` must equal the SNI. Toward a public destination the upstream certificate check ties the SNI to it. Toward a private or in-cluster destination (the ranges below) the SNI must also resolve there by the plain-chain rules below, or be that IP: an approved public name dialled to the kube API ClusterIP or a node's kubelet is unverified, so in enforce its host allow never matches and the request falls to the default before Envoy connects upstream. A PrivateLink name whose private DNS answers the endpoint, and an in-cluster service name, still verify. An IP literal in `Host` or the SNI is compared as an address: brackets, the port, its spelling and the IPv4-mapped form do not matter (`[::ffff:203.0.113.5]` is `203.0.113.5`); the evaluator (request hosts and policy host entries) and the capture config (request hosts and rule hosts) read IP literals the same way. A connection on a no-SNI chain carries a made-up name under `.nosni.invalid` instead (see `docs/features/node-controller.md`, "No SNI"); that name counts as no SNI. There `Host` must be the original destination's IP. A named `Host` is unverified unless `-nosni-named-host` is set: Envoy sends a named `Host` upstream as the SNI and checks the certificate against it, so the flag takes that check as enough. Which rule should hold is still open, so it is a flag; the default is the stricter one. Either way a `Host` naming another IP fails Envoy's upstream check (an IP `Host` sends no SNI, and the certificate is checked against that IP), and no lookup is made. The record marks such a connection `no_sni` and never carries the made-up name. On the plain HTTP chain the original destination (`destination.address`) must be among the addresses `Host` resolves to through the cluster DNS (A and AAAA records), and an IP `Host` must equal it. Toward a private or in-cluster destination (RFC 1918, `100.64.0.0/10`, loopback, link-local, IPv6 ULA), a single-label `Host` depends on the pod's namespace, so it is unverified without a lookup and the record keeps it as sent: in enforce, a host allow for `http://my-svc/` never matches and the request falls to the default. A two-label `Host` is resolved as is (a private zone such as `corp.internal`) and then as `<host>.svc.<cluster domain>`; a `Host` ending in `.svc` is resolved as `<host>.<cluster domain>`; other names are resolved as is. The cluster domain comes from the `svc.` entry of the processor's resolv.conf search list, else `cluster.local`. Answers are cached for 30 seconds, at most 4,096 hosts, and the least recently used host is evicted first. Concurrent asks for one host share one lookup, which runs on its own 2-second context: a client that resets mid-lookup does not cancel it for the others, and a timed-out or cancelled lookup is never cached. A request waits at most 2 seconds for all its lookups together, so a two-label `Host` tried both ways stays within the header budget. The check runs only after the connection is attributed, so a rejected connection costs no lookup. A request with neither attribute is not checked. A host that fails is unverified, by the same rule as an unknown model: it never satisfies a `host`, `destClass`, `llm` or `mcp.server` part of an allow or an exception, while a deny on those parts still matches, and a provider host that is unverified falls to the stricter of the `llm` and `other` defaults. The record and the access log mark it `host_unverified`. CDN answers that change between lookups can cause false mismatches. `method`, `path` and `header` predicates are not in the CRD yet; the matcher has a place for each.

`Classify` takes the provider from the host, the model from the path where the registry says the provider puts it there (Bedrock), else from a top-level field of the JSON body, read in constant memory and trimmed: `model`, or the field a registry that implements `BodyModelFields` names for the route (`modelId` on Bedrock `POST /async-invoke`; an empty name means `model`); a blank model is no model. It reports an unreadable model as `hasModel` with an empty model. The processor gives `Classify` the body as the MCP scanner reads it, with the same decoder and the same rules: a body in one `gzip`, `x-gzip` or `deflate` (zlib) coding is decoded as `Classify` reads it, in constant memory, up to 4 MiB, and a body in an ASCII-compatible charset is read as is while it is 7-bit. A NUL anywhere in the decoded body fails the read whatever the charset: UTF-8 JSON never holds one, while UTF-16 or UTF-32 without a byte order mark does, and some servers decode those (Python's `json.loads` detects them), so `{"model":...}` in UTF-16LE would otherwise read as no model. Anything else fails to read, so its model is unknown: `br`, `zstd` or any other coding, more than one coding, a decode that fails (a corrupt stream, a bad CRC or length), data after the compressed stream, a body that decodes to more than 4 MiB (even when the model came first), a byte over `0x7f` or a NUL under an ASCII-compatible charset, and any other charset (UTF-7, UTF-16, UTF-32, one not listed, or one that does not parse). A decode error reaches `Classify` only when it reads that far; the built-in one reads the whole body. A compressed body is decoded twice, once for `Classify` and once for the MCP scanner. A model the path carries is read without the body, so the body's coding does not matter for it.

The provider knowledge comes through the `Registry` interface:

| Method | Returns |
|---|---|
| `Endpoint(host)` | the provider slug, the region the host names, whether the provider is regional, and whether its model ids can name an account (`AccountScoped`); `ok` is false for any host that is not a model inference endpoint |
| `PathModel(provider, path)` | the model a path carries |
| `ModelSpellings(provider, host, model)` | the forms of a model id an entry may match, and the account a model ARN names |

A registry that also implements `ErrorShapes` gives the provider's own answers: `DenyResponse(provider, message)` for a blocked request and `StreamError(provider, message)` for the frame that ends a stream, each with `ok` false for a provider it has no shape for. Without it, or without a shape, a blocked request gets a generic JSON 403 and a cut stream ends with no frame.

`processor.Run` takes the registry in `Options.Registry`; `Main` passes `pkg/providers.Registry` (see "Provider registry and error shapes"). Without one the rule evaluator is not installed, since its `destClass` and `llm` targets would silently match nothing: the processor runs with no evaluator, logs a warning and reports the evaluator as unavailable. `evaluator.New(nil)` itself treats no host as a model provider, so no request is class `llm`.

### The MCP deny

`(*Evaluator).MCPDenyResponse` answers a blocked MCP request in JSON-RPC terms, so the client raises the error against its call and does not retry:

- Each call that has a method and an id gets an error with that id: code `-32003` (the MCP SDKs use `-32000` and `-32001` for their own errors), message `request blocked by the sandbox policy (rule <rule>)`, and `data` `{"rule", "origin"}`. The status is 200, as a server answers a request. A batch gets an array, one error per request; a notification or a response gets none.
- When the client accepts only an event stream (`EventStream`), the errors go as `text/event-stream`, one `message` event each.
- When there is no id to answer (notifications only, a stream open, an id that is not valid JSON), or a call could go unanswered (a `Truncated` batch, an `Unreadable` call whose id may be lost, or an `Unreadable` request, such as one with a second message after the first or an unfinished batch), the answer is 403 with one JSON error whose id is null. For a cut batch that is a choice: a 200 would answer the first 64 calls and leave the rest waiting. The client sees an HTTP error for the whole batch instead.

`evaluator.FailPosture` merges `onUnavailable` across the covering objects, `deny` winning and `"off"` objects not counting. The processor does not use it: the posture it acts on comes from the `bindings` table (see below).

## Provider registry and error shapes

`pkg/providers.Registry` is the registry `Main` uses. It adapts armoapi-go's `armotypes/aiproviders`, the public list of hosted model providers:

- `Endpoint` is `ClassifyGatewayEndpoint`: only inference hosts (and the SageMaker runtime) are model providers, not control planes, self-hosted gateways or LLMOps tools. The provider is the policy slug (`anthropic`, `openai`, `azure-openai`, `bedrock`, ...). Bedrock, SageMaker, Google and watsonx are regional; Bedrock is account-scoped.
- `PathModel` reads the Bedrock model id and the Gemini and Vertex AI model from the path, and takes the Azure OpenAI deployment as the model, since Azure serves the deployment whatever the body says.
- `ModelSpellings` gives the id, its normalized identity (`anthropic.claude-sonnet-4-5`), that without the vendor, and with the snapshot date, the base model of a Bedrock custom model, and the account of a model ARN.

`DenyResponse` and `StreamError` answer in the provider's own shape, with the message `request blocked by the sandbox policy (rule <rule>)` or `stream ended by the sandbox gateway: <reason>`:

| Provider | Blocked request | Stream cut by the gateway |
|---|---|---|
| `anthropic` | 403, `{"type":"error","error":{"type":"permission_error",...}}`, `x-should-retry: false` | SSE `event: error` with an `api_error` |
| `openai`, `azure-openai` and the OpenAI-compatible APIs (`xai`, `deepseek`, `groq`, `perplexity`, `together`, `fireworks`, `openrouter`, `anyscale`, `deepinfra`) | 403, `{"error":{"type":"permission_denied","code":"sandbox_policy_denied",...}}`, `x-should-retry: false` | SSE `data:` line with an `error` object |
| `bedrock`, `sagemaker` | 403, `x-amzn-ErrorType: AccessDeniedException`, `{"message":...}` | event-stream message, `:message-type: exception`, `:exception-type: internalServerException` |
| anything else, and hosts that are no model provider | 403, `{"error":{"type":"sandbox_policy_denied",...}}` | no frame: the stream just ends |

The stream frame goes only on an uncompressed streaming response (`text/event-stream`, or `application/vnd.amazon.eventstream` whose frames decode). Any other response that stalls, a JSON body for example, ends with no frame, since a frame there would leave its client a body it cannot parse.

What the SDKs do with these shapes, each with its default retry policy, against `test/spike/deny-shapes` (2026-12-04, local, no provider called):

| SDK | Blocked request | Stream cut |
|---|---|---|
| Python `anthropic` 2.17.0 | `PermissionDeniedError`, 1 request | `APIStatusError` with the message |
| Python `openai` 3.63.0 (Chat Completions and Responses) | `PermissionDeniedError`, 1 request | `APIError` with the message |
| Python `boto3` 1.44.18, standard retries (`invoke_model`, `converse`, SageMaker `invoke_endpoint`) | `AccessDeniedException`, 1 request | `EventStreamError` (`internalServerException`), from both `invoke_model_with_response_stream` and `converse_stream` |
| Node `@anthropic-ai/sdk` 1.17.0 | `PermissionDeniedError`, 1 request | `APIError` |
| Node `openai` 7.69.0 (Chat Completions and Responses) | `PermissionDeniedError`, 1 request | `APIError` |
| Node `@aws-sdk/client-bedrock-runtime` 3.1184.0 | `AccessDeniedException`, 1 request | `InternalServerException`, from both stream APIs |
| Go `anthropic-sdk-go`, `openai-go` v3, `aws-sdk-go-v2` `bedrockruntime` | the permission error, 1 request | an error from the stream, after the events before it |

A 500 from the same mock was sent 3 times by both Anthropic SDKs, which shows the request count sees retries. The Go row is `pkg/providers/sdk_test.go`, which runs with the unit tests. `test/spike/deny-shapes/run.sh` reruns the Python and Node rows; see `docs/spikes/2026-12-04-deny-shapes.md`.

`evaluator.OverloadResponse(registry, host)` is the answer to a request shed under overload (see "Overload shedding"), from `Registry.OverloadResponse` (armoapi-go's `GatewayOverloadResponse`), with the message `the sandbox gateway is overloaded; retry later`, `Retry-After: 2` and, for Anthropic and OpenAI, `retry-after-ms: 2000`. Unlike a deny, the SDKs retry it:

| Provider | Shed request | What the SDKs raise, after their retries (3 requests each) |
|---|---|---|
| `anthropic` | 529, `{"type":"error","error":{"type":"overloaded_error",...}}`, `x-should-retry: true` | Python and Node `OverloadedError`; Go an error with status 529 and type `overloaded_error` |
| `openai`, `azure-openai` and the OpenAI-compatible APIs | 503, `{"error":{"type":"server_error","code":"sandbox_gateway_overloaded",...}}`, `x-should-retry: true` | Python and Node `InternalServerError`; Go an error with status 503 and that code |
| `bedrock` | 503, `x-amzn-ErrorType: ServiceUnavailableException`, `{"message":...}` | `ServiceUnavailableException` (boto3 `invoke_model`, `converse_stream`; Node `InvokeModel`; Go `InvokeModel`) |
| `sagemaker` | 503, `x-amzn-ErrorType: ServiceUnavailable`, `{"Message":...}` | boto3 `ServiceUnavailable` |
| any other model provider | 503, `{"error":{"type":"sandbox_gateway_overloaded",...}}`, `Retry-After: 2` | not tested; a 503 is retried by the SDKs above |

The Anthropic and OpenAI SDKs (Python, Node, Go) and the Node AWS SDK waited the 2 seconds before each retry; boto3 and aws-sdk-go-v2 ignore `Retry-After` and use their own backoff.

Same SDK versions, mock and date as the table above.

## Overload shedding

The processor caps the inference requests in flight, per pod (`-max-pod-requests`, default 64) and on the node (`-max-node-requests`, default 1024). An inference request goes to a host the provider registry names and is not a WebSocket upgrade; it counts from its headers until its transaction ends, however it ends. On a headers-only route Envoy sends no bodies, but the route asks for the response trailers, so the ext_proc stream stays open until the response ends and the slot is held until then (measured on Envoy 1.40.2: with trailers skipped the stream closed at the response headers and a capped request freed its slot while its response still streamed). WebSockets, MCP and other streams to other hosts, and long polls are never capped: each would hold a slot for its whole life while costing the inference path nothing, and 64 of them would shed every inference call of an otherwise idle pod. Envoy's heap backstop still covers them. The pod is the binding in the `conns` entry. A request over either cap is shed at the headers, after the pod is identified and before anything else: the evaluator is not called and none of the request reaches the provider. The answer is the provider's overload error above, for the request's `Host`. A request that is refused because it cannot be attributed takes no slot.

The record ends `shed`, with `shed_reason` `pod_limit` or `node_limit` and the verdict `deny`, `enforce`, rule `framework.shed-pod-limit` or `framework.shed-node-limit`; C7 marks it `blocked`.

The verdict rollup in the backend reads any `framework.*` rule as one fault row; a shed is told apart by its rule and by `gateway.shed_reason`.

Shedding never fails the health path. Its body says `"overloaded":true` for 30 seconds after a request is shed at the node limit, and counts `nodeLimitSheds` and `podLimitSheds`; the node controller reports `overloaded` in the node status. A pod at its own limit is that pod's load, not the node's, so it is only counted. Envoy has its own backstop near its heap limit (see the node controller doc), which answers a plain `503 envoy overloaded` because it sheds before `ext_proc` runs.

## Capture

The processor records what it decrypts as the capture config asks (`pkg/capture`). It reads the config from the JSON file `-capture-config` at start, and refuses to start on an unknown field, an unknown level or a negative cap; with no flag it records nothing. A file that does not exist yet records nothing until it appears, which is how the processor starts before the node controller has downloaded a config. While it stays missing, a warning is logged every 5 minutes.

The file is read again every 5 seconds (`-capture-config-check`). When the parsed config differs from the one in use, the processor builds a new policy and swaps it in under an atomic pointer (`internal/captureconfig.Watcher`). A transaction keeps the policy it began with, so a swap only changes the transactions that start after it. A file that no longer parses, is over 1 MiB, or goes away, keeps the policy in use; a parse error is logged once and counted. The node controller writes the file whole (a temp file renamed over it), so a read never sees half of one; a ConfigMap mount, which the kubelet swaps through a symlink, reloads the same way. The debug server's `/stats` has `captureConfig`: `loaded`, `reloads`, `failures` and `last_error`. See the node controller doc for the download. The fields it reads are those of the capture config document: `defaultLevel`, `rules` (first match wins on `protocol`, `host` or a subdomain of it, `hostPrefix`, `hostSuffix` and `pathContains`), `maskKnownCredentialHeaders`, `extraCredentialHeaders`, `maxFragmentBytes` (default 64 KiB) and `maxTransactionBytes` (default 1 MiB). An empty `defaultLevel` is `none`. Rules match on the host lowercased, without a port or a trailing dot.

The processor gets a body only on a route the node controller streams: a capture rule at `full`, the default at `full`, or a host a policy rule reads the model or account of (node controller doc, "Body mode per route"). On any other route Envoy sends the headers only, so a `full` level there records the headers.

Capture starts only once the policy stage lets the request through, so a request refused at the headers (such as `framework.no-cached-policy`) records and exports nothing. With no exporter nothing is recorded.

| Level | Recorded |
|---|---|
| `none` | nothing |
| `headers` | the request and response header blocks |
| `full` | the header blocks and both bodies, split into fragments at `maxFragmentBytes` and cut at `maxTransactionBytes` across both bodies; a cut ends the body with an end-of-stream fragment and marks the transaction truncated |

A header block is the request line (`METHOD path HTTP/1.1`) or the status line (`HTTP/1.1 200 OK`), as the node-agent tap records them, whatever protocol the client used, then the headers sorted by name in HTTP/1.1 form, with `Host` set from `:authority`. Credential headers (`authorization`, `proxy-authorization`, `x-api-key`, `api-key`, `x-goog-api-key`, `x-amz-security-token`, `x-amzn-authorization`, `cookie`, `set-cookie`, unless `maskKnownCredentialHeaders` is false, plus `extraCredentialHeaders`) are recorded as `[masked]`. A build can replace that with `Options.Mask`, which builds the masking from the capture config. Bodies are recorded as they arrived from the client and the upstream; a body that ends in trailers gets an empty end-of-stream fragment. The exporter gets a context that is not cancelled when the stream ends. WebSocket frames are not recorded.

When the transaction ends, the processor hands it to the exporter, with the same transaction id as the verdict record:

```go
type Exporter interface {
	Export(ctx context.Context, tx capture.Transaction)
}
```

`Export` runs on the request path and must return quickly. `capture.Log`, the default, logs one debug line per transaction with no content (to `slog.Default()` when its `Logger` is nil); `capture.Nop` drops them. A build that uploads fragments passes its own in `Options.Exporter`.

## Policies and degraded decisions

The processor runs its own informers on `SandboxPolicy` and `ClusterSandboxPolicy` (`internal/policysource`, contract C11), with the pod's service account, which needs `list` and `watch` on both kinds across all namespaces. For each request it resolves the policy references the lookup names by UID in the informer cache, and hands the evaluator the `http` section of each, unmerged, as `Request.Sections`. A reference cached at another generation yields the cached copy; a UID the cache does not hold is missing.

The pod's fail posture never comes from those sections, because the section that is missing can be the one that says `deny`. It comes from the `bindings` table.

A workload's policy is stale from the earliest of: node-agent's lookup serving from its cache, either informer losing the API server (each informer keeps its own outage clock), or a referenced policy not resolving. After `-stale-after` (5m) its decisions are degraded (`internal/stale`). A workload keeps its clock while it is idle. It leaves the tracker only when its policy resolves or when its removal is confirmed: a request finds its cgroup unbound, or the once-a-minute sweep of the kernel bindings table does not find it. The tracker times at most 65,536 workloads and never drops a live one to make room. A newly unresolved workload that arrives while it is full gets an entry of unknown age, up to 65,536 more, and is degraded at once; it stays degraded when a slot opens later. If even those run out, the tracker can no longer tell which workload it turned away, so until the processor restarts every workload it newly admits starts with an unknown age. A sweep removes an entry only if no request observed it after the sweep read the bindings table.

The informers index the objects by UID themselves, so an object deleted and created again under the same name no longer resolves under its old UID. Every list and watch call is counted where it is made: a failure starts that informer's outage clock, a success or any event ends it. Each request gets its own copy of the sections.

Before any body is read, a decision table (`internal/extproc/decide.go`) settles what does not need the evaluator. The first matching row wins:

| Condition | Result |
|---|---|
| No covering policy cached, evaluator present, posture `deny` | the processor's own 403 at the headers, rule `framework.no-cached-policy`, degraded; the evaluator is not called |
| No covering policy cached, otherwise | passes, degraded, nothing evaluated |
| No evaluator | passes |

On a headers-only route Envoy's first message carries `protocol_config` with `request_body_mode: NONE`. The request is then decided at its headers. When it has a body, `Classify` reads an error instead, as for a body it cannot decode: a provider request's model is unreadable, so a deny on a model or account matches it and an allow does not. An MCP request with a body is marked `Unreadable` the same way. Waiting for a body that never comes would let the request reach the upstream undecided. The record has `headers_only: true`, and `model_unreadable` is not set on it. Such a transaction ends `headers_only` when Envoy closes the stream after the response: the processor saw no body, so it cannot tell a finished response from an abort.

Otherwise `Evaluate` runs, and an enforce-mode deny blocks unless the decision is degraded on an `allow` pod, which passes and is recorded as `would_deny`. Every TLS connection is decrypted, so there is no decrypt list to check the host against.

Both blocks above happen at the request headers, so none of the request reaches the provider; the provider is not known yet, so the answer is the processor's own 403. `GET /healthz/processor` on `-health-socket` answers 503 until both informers have synced once and delivered that list to their handlers, then 200 with `{"evaluator":"available|unavailable","degradedDecisions":N,"stuckEvaluatorCalls":N,"overloaded":bool,"nodeLimitSheds":N,"podLimitSheds":N,"bodies":"per-route|all"}`. `bodies` tells the node controller whether the evaluator needs only the bodies the policies show (`per-route`: the rule evaluator, or none) or may read any (`all`: a registered evaluator); until it says `per-route` every route streams. The processor refuses to start when `-chunk-budget` would let an answer to request headers outlast Envoy's 15 s `message_timeout`.

## Streams

| Package | What it does |
|---|---|
| `pkg/jsonscan` | reads named top-level string fields, such as `model`, from a JSON request body in constant memory |
| `pkg/jsonrpc` | reads each JSON-RPC message's `method`, `id` and `params.name` from an MCP request body, or from an event's data, in constant memory |
| `internal/sse` | splits a server-sent event stream into events, whatever the chunk boundaries |
| `internal/streamfmt` | recognises Anthropic Messages, OpenAI Chat Completions and OpenAI Responses events, and tracks the items, the stop reason and the end of the stream |
| `internal/renumber` | removes items from a stream and renumbers the ones after them |
| `internal/eventstream` | AWS event-stream frames (Bedrock) |
| `internal/wsframe` | WebSocket frames after an upgrade |

On an uncompressed SSE or AWS event-stream response (content type matched case-insensitively) the processor forwards whole events only. The bytes of an event that has not ended yet are held until it does, and are forwarded at the end of the stream or before its trailers. An event larger than 1 MiB is forwarded as it comes from that point until it ends. So a stream-error frame that ends the stream never lands inside an event. A compressed response (an upstream that ignored `identity`) and an event stream whose frames fail to decode pass through as they arrive, and get no frame. Other responses are forwarded as they arrive.

### WebSocket frames

A WebSocket's frames reach the processor on a second ext_proc stream, from Envoy's observer filter (`sandbox.ext_proc_observer`, see "Upgrades" in the node controller doc): the main stream of a streamed upgrade route is headers-only, so the main filter never holds a frame and the server's close frame reaches the client. A stream whose first message has `observability_mode` set is an observer stream: the processor never answers it, needs no identity, decides nothing, takes no slot and does not count as a transaction (`Total`, `Active`). It reads the `x-request-id` from its request headers and decodes the frames each way with `internal/wsframe`. Its stream ends with a close or a reset, about `extproc.ObserverCloseTimeout` (2 s, the filter's `deferred_close_timeout`) after the HTTP stream.

The main stream still decides the upgrade at its headers, as before. Envoy marks it with gRPC metadata `x-sandbox-observed: true`; when such an upgrade passes, the processor holds its record, keyed by the transaction id (Envoy's `x-request-id`, regenerated for every pod request), until both streams have ended, then emits one record with the observer's counts added: `request_bytes`, `response_chunks`, `response_bytes` and `websocket`, `observability_mode: true`, `headers_only` false, and `ended` `stream_closed` where the main stream alone would say `headers_only`. An observer that has not ended 5 s after the main stream (`joinWait`) lets the record go out without its counts, still `headers_only`; its counts are then dropped, as are an observer's for an upgrade that was refused or not marked. On shutdown, once the gRPC server has stopped, records still waiting go out without their counts, and the processor waits for any record a 5 s timer is already writing, before the record outputs close; an upgrade that ends after that point emits at once, without a join.

The record's `stop_reason` comes from `streamfmt`: Anthropic's `stop_reason`, OpenAI's `finish_reason`, or the status of a Responses stream's closing event.

Removal has no policy rule yet. `extproc.Config.Remove` (`app.Config.Remove`) turns it on: once per SSE response it gives the filter that picks the items to remove, and the processor runs `internal/renumber` over what it forwards. Only `test/processor-it -remove-first-tool` sets it. The record still counts the stream the provider sent. If the editor meets an event too large to edit once it knows the stream's format, it ends the stream with the evaluator's `StreamError` and the record ends `edit_error`, because forwarding that event unedited could leak a removed item.

## The record

Every transaction ends in one record, whatever ended it: an allowed request, a blocked one, a rejected connection, or the stall watchdog. The JSON log line (and `-records`) carries the full transaction. OTLP gets the verdict record of contract C7: one log record per transaction, family `R-L7-GW` (the instrumentation scope name), with no request or response bytes (`internal/record`).

Its attributes use the C7 names as they are:

| Attribute | Value |
|---|---|
| `crd_uid`, `crd_revision`, `rule`, `origin`, `verdict`, `mode` | from the verdict. A connection refused before any policy applied is `deny` in `enforce` mode, with rule `framework.` plus the reject reason (`framework.no-connection-entry`, for one) |
| `would_deny`, `degraded` | as on the log line |
| `tier` | always `gateway` |
| `fail_posture`, `namespace`, `pod`, `container`, `controller_kind`, `controller_name` | the identity |
| `provider`, `model` | what `Classify` returned |
| `destination_state` | `blocked` for a denied, rejected or shed request, otherwise `inspected`. The processor never sees passthrough traffic |
| `fail_open_window` | the pod's health gate was failing open or recovering when the request arrived |
| `upstream_content_encoding` | only when the upstream answered with an encoding other than `identity` |
| `conn_local_addr`, `conn_local_port`, `orig_dst` | the join key. `request_position` is never sent (above) |

Everything else the processor measured goes under `gateway.`: the transaction id, authority, method, path and protocol, status, how the transaction ended, byte and event counts, timings, the reject reason, and the kernel half of the identity. `gateway.no_sni` is `true` on a transaction from a ClientHello with no SNI. `gateway.headers_only` is `true` on a transaction whose route sent no bodies, however it ended (denied, shed, aborted or `headers_only`).

An MCP transaction also has `gateway.mcp_server` (the host), `gateway.mcp_method` and `gateway.mcp_tool` (comma-separated for a batch), `gateway.mcp_protocol_version`, `gateway.mcp_batch`, `gateway.mcp_truncated`, `gateway.mcp_unreadable` (the methods were not known, so only a deny could match), and, for an event-stream response, `gateway.mcp_response_messages` and `gateway.mcp_server_requests`: the methods of the requests the server sent back, such as `sampling/createMessage`, up to 16. The JSON log line has the same under `mcp`.

Each export carries the resource attributes `service.name` (`sandbox-egress-gateway`), `k8s.node.name` (from `NODE_NAME`), `account`, the tenant, from `ACCOUNT_ID`, and `k8s.cluster.name` from `CLUSTER_NAME` (left out when it is unset). The backend's ingester keys records on `account` (SUB-9954).

The records are batched once a second. By default they are POSTed as OTLP/HTTP protobuf to `-otlp-endpoint`, with no authentication. A build that sets `processor.Options.Records` uploads them through that function instead, with its own transport and credentials, and `-otlp-endpoint` is then ignored with a warning. The ARMO build sends them over OTLP/gRPC with the node-agent's account and access key.

A flush is split into requests of at most 1,000 records and 4 MiB encoded (a gRPC collector's default limit), so long `gateway.path` values cannot push a request over it. A record too large for any request is dropped and counted failed on its own. A request that fails counts only its own records failed; the requests after it are still sent. One five-second deadline covers the whole flush, so a hanging collector costs one timeout however many requests are queued, and the records not sent by then count failed.

When an OTLP/HTTP collector reports rejected records in an HTTP 200 response, the processor logs the rejected count and counts only those records as failed. It does not retry the batch. A warning with zero rejections leaves the whole batch counted as sent. The processor counts a request as failed if the response is malformed or exceeds 4 MiB after decompression.

## Flags

| Flag | Default | |
|---|---|---|
| `-listen` | `unix:///run/kubescape-sandbox/extproc.sock` | gRPC address for Envoy |
| `-maps-dir` | `/sys/fs/bpf/kubescape-sandbox/http` | where `conns` and `bindings` are pinned |
| `-listener-port` | `18443` | the redirect listener's port, part of the 20-byte `conns` key |
| `-ports-file` | empty | the pod's blue/green color from `drainctl color`; its listener port overrides `-listener-port` |
| `-lookup-socket` | `/run/kubescape-sandbox/lookup.sock` | node-agent's workload lookup |
| `-lookup-refresh` | `5s` | ask node-agent again once a cached answer is this old |
| `-chunk-budget` | `3s` | the stall watchdog, and the budget of each evaluator call and body write; `0` turns the watchdog off |
| `-max-evaluator-calls` | `64` | evaluator calls in flight, stuck ones included |
| `-max-pod-requests`, `-max-node-requests` | `64`, `1024` | inference requests in flight per pod and on the node; past either, new ones are shed; `0` is no limit |
| `-stale-after` | `5m` | how long a workload's policy may go without a source before its decisions are degraded |
| `-health-socket` | `unix:///run/kubescape-sandbox/processor-health.sock` | where `GET /healthz/processor` is served |
| `-otlp-endpoint`, `-records` | empty | where records go besides the log; a build's `Options.Records` replaces `-otlp-endpoint` |
| `-debug-addr` | `127.0.0.1:9102` | debug server, no authentication |
| `-capture-config` | empty | JSON capture config to record by, reloaded when it changes; empty records nothing |
| `-capture-config-check` | `5s` | how often `-capture-config` is checked for a change |
| `-nosni-named-host` | off | on a no-SNI chain, take a named `Host` as verified (Envoy checks the upstream certificate against it); off, `Host` must be the destination IP |

## Testing

`go test -race ./...` covers the packages. `internal/extproc` tests the evaluator seam against a fake evaluator whose calls can be made to stall or panic. The pinned-map test in `internal/conntable` needs root and runs as root in CI. `pkg/providers` runs the rule evaluator with the real registry (an unapproved model on a provider host that a host allow also names is denied, a request with no model is judged on provider and region), and the Go provider SDKs against each deny, overload and stream-error shape. `internal/extproc` checks the per-pod and node caps, that a slot comes back when its transaction ends or its stream is cancelled, that WebSockets and other hosts are not capped, that a second set of headers on one stream takes no second slot, and that an unattributed request takes none. It also checks that an observed upgrade emits one record with the observer's frame counts whichever stream ends first, that an observer stream gets no answer, needs no identity and counts as no transaction, that a refused upgrade waits for no observer, and that a record whose observer never ends still goes out without the counts. Negative control: a main stream not marked observed emits at once.

`TestThirtyMiBPromptUnder16MiB` sends a 30 MiB prompt in 64 KiB chunks through an enforce-mode evaluator that scans the whole body with `jsonscan`. The processor runs in a child process, so the test client's own allocations are not counted, and samples its heap every millisecond. Its live heap (what each GC finds still reachable) must grow by less than 16 MiB. The 16 MiB budget is a budget for live heap, the memory the processor holds on to. On a laptop it grows by about 11 MiB, most of it gRPC's buffer pool, and by 10 to 12 MiB for prompts from 10 to 60 MiB, so the body is streamed, not held. The peak `HeapAlloc` is about 22 MiB over a 1 MiB base and is only logged: it also counts each chunk's short-lived copies (gRPC's receive buffer and protobuf's copy of the body) until the next GC, so it measures GC pacing, which `GOGC` and `GOMEMLIMIT` set, rather than what the processor keeps.

`test/integration/run.sh` runs Envoy with `test/processor-it`, which is the same server against an in-memory table that names one fixed pod, because the stack has no eBPF redirect. The fixture runs with `-evaluator`, a test evaluator that denies the model `denied-model`, and with `-policies test/integration/policies.yaml` instead of an API server. It checks a streamed call end to end, that the record names the pod, that no record carries a `request_position`, for three HTTP/1.1 requests on one connection or for an HTTP/2 request, that a request for the denied model gets the evaluator's 403 and a `denied` record, that a client cannot change the address the processor sees, that an empty table refuses the request, and that the shipped processor image will not start without the maps. With `-max-pod-requests=1`, then `-max-node-requests=1`, a request sent while a slow stream holds the slot gets Anthropic's 529 `overloaded_error` and a `shed` record, the health path stays 200, the node is overloaded for the node limit only, and the next request goes through.

`SDK=1 test/integration/run.sh` (CI job "SDK streams") runs the stack with `-remove-first-tool` and a policy that decrypts both hosts, then streams three mock scenarios with the provider SDKs through Envoy as `it-pod`, trusting only the gateway CA. With no redirect in the stack, each client sends its connections to the providers' hosts on port 443 to Envoy's redirect listener itself, keeping the provider's URL, SNI and Host. The SDKs are Python `anthropic` 2.6.0 and `openai` 3.46.0, Node `@anthropic-ai/sdk` 1.6.0 and `openai` 7.53.0, each with the raw event iterator and the stream helper (`test/sdk`). The scenarios are Anthropic text, tool, text (`s4-a-text-tool-text`), an OpenAI chat response with two tool calls (`s4-o-baseline`), and a Responses function call followed by a message (`s4-r-baseline`). It also streams `s4-a-trailers` with streamcheck: the tool is removed, the last event's blank line is a lone CR, and the body ends in an HTTP trailer (the generated Envoy config enables trailers on the mock's cluster). The processor must forward the event the editor still holds before it answers the trailers. `test/sdk/check.py` requires that no SDK raises, that the removed call is gone and the remaining indexes run from 0, that Anthropic's second text block (index 2 upstream) arrives as index 1 with the stop reason still `tool_use`, that Responses sequence numbers stay contiguous, and that no helper's final object holds the removed item.

`MCP=1 test/integration/run.sh` (CI job "MCP through the gateway") runs the processor with `-open-evaluator`, the rule evaluator of `pkg/evaluator` with the real registry, on `test/integration/policies-mcp.yaml`: the compiled `approvedMcpServers` shape with one approved server. The client is the official Python MCP SDK (`mcp` 2.3.0, `test/mcp`), which, like the SDK job's clients, sends `*.example.com` on port 443 to Envoy itself; the server is the mock's `/mcp`, which answers `tools/call` on an event stream and logs every request it gets. In audit the unapproved server works and its records carry `would_deny`, rule `approvedMcpServers/http-confine`, origin `http/T1` and the methods; the approved server has no `would_deny`. In enforce the approved server works, and the unapproved one fails with `McpError` `-32003` in under 10 seconds, no method reaches the mock, and no method is sent twice. With `policies-mcp-default.yaml` a server no rule names fails with rule `default/mcp`. Last, with a headers-only capture config (a plain request's record says `headers_only`), the deny still answers the call by its id: MCP-shaped requests stream. `pkg/evaluator` also runs the official Go SDK against `MCPDenyResponse`, in JSON and as an event stream: it raises `*jsonrpc.Error` `-32003` for a blocked `tools/call` and fails `Connect` for a blocked server, sending each method once.

`test/smoke/run.sh` (CI job "Processor image smoke") runs the shipped image itself in kind: as its own user, against empty `conns` and `bindings` maps pinned in the node's bpffs (`test/smoke/pinmaps`), with a service account against a real API server and the storage CRDs. The account starts with no RBAC, so the health path must answer 503; once a ClusterRole with `list` and `watch` on both kinds is bound to it, the informers sync and it must answer 200 with `"evaluator":"available"`, since the shipped build has the provider registry. The same image with no maps must exit with "open the connection tables". The processor opens the maps as a non-root user with no capabilities. A kernel that refuses `bpf()` to unprivileged users (`kernel.unprivileged_bpf_disabled` on older kernels) would need `CAP_BPF` for it; the smoke job shows what the CI runner's kernel allows.

### Latency

`test/bench/latency.sh` starts the integration stack in its own compose project, with the test evaluator in enforce mode and the mock streaming 40 text deltas 20 ms apart. `latbench` sends the same streamed request 200 times straight to the mock's TLS listener and 200 times through Envoy and the processor, each on a new connection. The script prints, for time to first token and the gap between events, the p99 of the proxied path minus the direct path, and fails above +10 ms or +1 ms. It also prints the processor's own time per response chunk from its records.

The CI job "Latency bench" runs it three times on GitHub's Ubuntu runner, where Docker runs natively. It reports and does not gate yet, because shared runners are noisy too. Its first three runs added 1.74, 1.64 and 1.79 ms to TTFT at p99, and 0.24, 0.26 and 0.27 ms to the event gap. The processor spent 28 µs per chunk on average, and the slowest chunk of a call was at most 108 to 183 µs at p99.

A laptop is not the place to judge the 1 ms budget. Three runs on an Apple M1 Pro (8 cores, 16 GB, macOS 15.7, Docker Desktop with 8 CPUs) added 3.3, 13.0 and 7.3 ms to TTFT at p99, and 1.88, 1.98 and 0.84 ms to the event gap. The processor's own work is about 40 to 65 µs per chunk on average, but single chunks took up to 9 ms. With `GODEBUG=gctrace=1`, the processor's GC stop-the-world phases took 0.7 to 2.3 ms of wall clock in Docker Desktop's VM, against tens of microseconds on a native Linux host, and the direct path's own p99 event gap was 30 ms for events sent 20 ms apart. The VM's scheduling is larger than the budget being measured.

