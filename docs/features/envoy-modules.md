---
type: reality
status: active
owner: jnathangreeg
scope: repo
---

# Envoy modules

The gateway's own Envoy code is written in Rust and loaded as Envoy dynamic modules. It lives in `modules/`, a Cargo workspace, and ships in an image built from Envoy's official one (`build/envoy/Dockerfile`).

The workspace holds two crates. `wire` classifies the first bytes a client sends. `filters` builds the module Envoy loads, `libsandbox_gateway.so`, with a listener filter and a network filter. `sniff` uses `wire` to replace Envoy's `tls_inspector` and `http_inspector` on the redirect listener. `late_bytes` runs on the L4 chains: it catches a TLS or HTTP client that `sniff` didn't see, and learns destinations whose server speaks first, so `sniff` stops waiting for them. `wire` also makes the server names for ClientHellos with no SNI, and `sniff` gives such a connection a chain of its own (see "No SNI").

## Why Rust

A module runs inside Envoy, on traffic from the sandboxed pods. A panic that escapes a module aborts Envoy and takes down every pod's egress on the node. The Go SDK also passes Go pointers to C, which Envoy only tolerates with `GODEBUG=cgocheck=0`. The Rust SDK wraps each entry point in `catch_unwind`, so the module crates build with `panic = "unwind"` (set in the workspace profile) and a panic closes one connection, not the node.

## Layout

| Path | What it is |
|---|---|
| `modules/Cargo.toml` | The workspace. `[workspace.dependencies]` pins Envoy's Rust SDK (`envoy-proxy-dynamic-modules-rust-sdk`) to the git tag `v1.40.2`, the Envoy release the gateway runs. Module crates take it with `workspace = true`. |
| `modules/rust-toolchain.toml` | Rust 1.97.1, the version Envoy v1.40.2 builds its own Rust with. |
| `modules/filters` | The module, a `cdylib` named `sandbox_gateway`: `sniff.rs`, `late_bytes.rs` and `server_first.rs` (the cache they share). Clippy denies indexing and unchecked arithmetic here too. The feature `panic-trigger` exists for the integration test only (see below). It reads its settings with `serde_json`. |
| `modules/wire` | The classifier, and `wire::late`, which feeds it a connection's bytes as they arrive, and `wire::nosni`, the made-up server names. No Envoy dependency, no `unsafe`, and clippy denies indexing and unchecked arithmetic in it, so out-of-bounds reads and overflows are compile errors rather than panics. |
| `modules/fuzz` | The `cargo-fuzz` targets `classify`, `late` and `nosni`, and their seed corpora. A workspace of its own, since it builds with nightly and sanitizer flags. |
| `build/envoy/Dockerfile` | `envoyproxy/envoy:v1.40.2` with every `lib*.so` the workspace builds under `/usr/local/lib/envoy/modules`, which is `ENVOY_DYNAMIC_MODULES_SEARCH_PATH`. The builder has clang and libclang, which the SDK's build script needs for bindgen. `envoy-netns-launch` is `cmd/envoy-netns-launch`, a static Go binary built in its own stage, with `cap_sys_admin=p` (permitted, no effective bit); it execs only `/usr/local/bin/envoy`. With `SANDBOX_GATEWAY_NETNS_UPSTREAM=true`, `run-envoy.sh`'s last step uses it to start `envoy` with `SYS_ADMIN` ambient, for upstream connections in the pod's network namespace (`-netns-upstream`, see `docs/features/node-controller.md`). `envoy` itself has no file capabilities; the build fails if it is missing, a symlink, or has any. |

## The classifier

`wire::classify(buf)` looks at the bytes a client sent first, after any PROXY protocol headers (see "PROXY protocol" below), and returns one of:

| Result | When |
|---|---|
| `Tls { sni, alpn }` | A well-formed TLS ClientHello. `sni` is its `host_name`, `alpn` its protocol names in order. |
| `Http { method, version }` | An HTTP/1.0 or HTTP/1.1 request line in the lenient forms servers take, or an HTTP/0.9 line (`version` `Http09`). |
| `H2Preface` | The full 24-byte HTTP/2 preface (h2 with prior knowledge). |
| `HttpOverLimit` | HTTP/1 the classifier stops reading: a valid request-line prefix of `MAX_REQUEST_LINE` bytes with no end, or more than `MAX_LEADING_CRLF` leading CR/LF bytes. |
| `ProxyOverLimit` | A PROXY protocol header that doesn't end within its limit (107 bytes for v1, `MAX_PROXY` (536) in all), or a v1 header whose first LF has no CR before it. |
| `Need(n)` | Undecided. No verdict is possible before `n` more bytes arrive. |
| `Other` | Anything else, including malformed TLS or HTTP. |

It is a pure function: no state between calls and no I/O, and its work is linear in the input. The caller keeps the bytes and calls again when more arrive. Every undecided state is bounded: at most 16 leading CR/LF bytes, 64 TLS records (about 16.7 KiB on the wire) or an 8 KiB request line, then a verdict: `Other` for TLS, `HttpOverLimit` for HTTP/1. PROXY headers add at most 536 bytes before that.

**Leading CR and LF bytes are skipped before an HTTP/1 request line only**, as RFC 9112 asks of HTTP servers (it requires ignoring at least one empty line). Up to `MAX_LEADING_CRLF` (16) bytes are skipped, and more is `HttpOverLimit`: lenient HTTP servers skip more. CR/LF before a ClientHello or the h2 preface is `Other`, because no TLS stack or h2 server accepts those bytes. `wire::crlf_prefix(buf)` gives the count, so the caller can drain them before it hands the connection to the HTTP chain.

**TLS.** A ClientHello may be split over several TLS records, and over several reads. A post-quantum ClientHello (an X25519MLKEM768 key share) is 1.5 to 2 KiB, more than one TCP segment, and TLS lets a sender split a handshake message over records. The classifier joins the payloads of consecutive handshake records until it has the whole handshake message, then parses it. The record rules follow RFC 8446. The ClientHello checks follow BoringSSL's parsing (Envoy's TLS library). Two limits and the SNI alphabet are the classifier's own:
- Every record has content type 22, a legacy version 3.x with any minor (RFC 8446 says to ignore it), and a length from 1 to 16,384. A handshake record can't be empty.
- The message is a ClientHello whose body is at most `MAX_HELLO` (16,384) bytes, not counting its 4-byte header.
- The message spans at most `MAX_RECORDS` (64) records. Past that it is `Other`. Without this cap, a legal maximum-size hello in 1-byte records is about 98 KiB on the wire, and joining it again on every call would cost quadratic time.
- The vectors in the message (session id, cipher suites, compression, extensions) nest exactly, with no bytes left over.
- `server_name` holds exactly one `host_name` of 1 to 255 bytes. The classifier also requires printable ASCII (0x21 to 0x7e), because the SDK takes the name as `&str`. BoringSSL accepts any name that is not empty and has no NUL, so a hello BoringSSL would take can be `Other` here.
- ALPN holds at least one name and no empty names. Names that are not UTF-8 are skipped.
- Any extension type that appears twice makes the hello malformed.
- Bytes after the handshake message (early data, the rest of the record) are not looked at.

**For the listener filter:** an `Other` verdict on bytes that start with 0x16 must be denied (closed), not passed through to the L4 chain. Otherwise a malformed or over-long ClientHello would be a way around TLS inspection.

**HTTP/1.** The request line is `method blanks target blanks HTTP/d.d`, then any blanks and CRs, then LF, and it must end within `MAX_REQUEST_LINE` (8,192) bytes. A blank is a run of spaces or tabs. That is wider than RFC 9112 on purpose: real servers take double spaces, tabs, trailing whitespace and `\r\r\n`, and a line a server takes but the classifier calls `Other` would pass the L4 chain uninspected. The method is any RFC 9110 token of any length within the line, the same alphabet as Envoy's `http_inspector`, so WebDAV and other extension methods count as HTTP (nginx and Go take long methods). The target is any run of bytes other than a space, a control character or DEL. The version is `HTTP/`, one or more digits, a dot, one or more digits, as nginx, Go and Python read it: major 1 with minor 0 is `Http10`, any other (`HTTP/1.2`, `HTTP/01.1`, `HTTP/2.0` on a request line) is `Http11`.
- **HTTP/0.9.** A line with no version (`GET /\r\n`) is `Http` with version `Http09` when the method is one of `GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `OPTIONS`, `PATCH`, `TRACE` or `CONNECT` (case-sensitive) and the target starts with `/`, `http://` or `https://` (scheme in any case). Both conditions keep other text protocols out: Redis `GET key`, memcached `get /k`, SMTP `EHLO host` and NATS `CONNECT {...}` stay `Other`. The cost: a Redis inline command `GET /key` (a key starting with `/`) is HTTP, so it is flagged on L4, and reset in enforce.
- **Binary protocols stay `Other`.** The tests check MongoDB, Redis (RESP and inline), Postgres (startup and SSLRequest), MySQL, SMTP, FTP, NATS and SSH first bytes.
- **Known gaps.** Some servers take lines the classifier calls `Other`, which pass L4 uninspected when they come late: a space inside the target (`GET /a b HTTP/1.1`, which some servers split at the last space), and Python's `http.server` separators other than SP and HTAB (`\x0b`, `\x0c`, `\x1c` to `\x1f`, which `str.split()` treats as whitespace). With `-listener-filter=stock` there is no `late_bytes` at all, so nothing late or behind a PROXY header is flagged there.

**PROXY protocol.** A pod can put a PROXY header in front of TLS or HTTP to a server that takes one (an ingress with `use-proxy-protocol`, say), which also spoofs the client address that server sees. Classified as a whole, those bytes would be `Other` and pass L4 uninspected, so the classifier skips the header and classifies what follows:
- **v1**: `PROXY TCP4 `, `PROXY TCP6 ` or `PROXY UNKNOWN`, then anything up to CRLF within 107 bytes (the spec's maximum). The addresses aren't checked, so a header with bad addresses is still skipped. The first LF must have a CR before it: nginx reads an `UNKNOWN` header on to the first CRLF, so `PROXY UNKNOWN\nx\r\n` followed by TLS would hide the TLS if the header ended at the bare LF. A bare LF, or no LF within 107 bytes, is `ProxyOverLimit`. The 107-byte window applies whatever room stacked headers left, so a line is told apart from a request line the same way; a header that is longer than the room left is `ProxyOverLimit`. A line that is also an HTTP request line (`PROXY TCP4 HTTP/1.1`) is HTTP with method `PROXY`. A header after leading CR/LF is no header: servers read PROXY at byte 0 only.
- **v2**: the 12-byte signature, then 16 bytes in all plus the length they announce. Version and command aren't checked. `Need(n)` is exact inside the header.
- **Stacked headers** (an L4 proxy that keeps the bytes, in front of one that takes PROXY) are skipped together, up to `MAX_PROXY` (536) bytes, the receive buffer the spec says is always enough. A header that doesn't end within the limit is `ProxyOverLimit`, never `Other`.
- `wire::proxy_prefix(buf)` says whether the bytes start with headers and how long they are. `looks_tls` and `tls_pending` look past them too.

**`Need(n)` never asks for more than the decision takes.** Waiting for `n` more bytes before calling again can't miss a verdict. Inside a TLS record body `n` is exact: no byte there can decide anything until the message is complete. The bytes of a record header or a handshake header can each decide on their own (a wrong content type, a message that isn't a ClientHello), so there `n` is 1. On an HTTP request line `n` is always 1, because any byte can end the line or break it. The tests check this at every prefix of every vector. The fuzz target checks it at every prefix of every input up to 1 KiB, and at 16 prefixes of longer inputs.

## The sniff listener filter

The node controller puts it on the redirect listener after `original_dst`, as `sandbox_gateway.sniff` when started with `-listener-filter=module`. The default is `stock` (see "Turning it on" below). Its config is empty, or JSON with one optional block, `nosni` (see "No SNI" below); an unknown field, or a bad value, refuses the listener. It peeks at up to `MAX_READ` bytes (16,708: the largest ClientHello the classifier takes, `MAX_HELLO` plus its header in `MAX_RECORDS` records), never reads them, and calls `wire::classify` each time more arrive:

| Verdict | What the filter sets | Chain |
|---|---|---|
| `Tls` | transport protocol `tls`, the server name lowercased, the ALPN list | `tls` |
| `Tls` with no SNI, `nosni` set | transport protocol `tls`, the ALPN list, then the destination's made-up server name (below) | `nosni-<destination>` |
| `Tls` with an SNI under `.nosni.invalid` | closes the socket, counts `sniff_tls_denied` | none |
| `Http` | drains the leading CR/LF bytes off the socket, then application protocol `http/1.1` or `http/1.0` | `http` |
| `H2Preface` | application protocol `h2c` | `http` |
| `HttpOverLimit` | application protocol `http/1.1`, nothing drained | `http` |
| `Need` | nothing, and waits; on bytes that start a TLS record it sets transport protocol `tls` at once | waits |
| `Other`, bytes whose first byte after any CR/LF is 0x16 | closes the socket, counts `sniff_tls_denied`, logs at debug | none |
| a whole PROXY header, whatever follows; or `ProxyOverLimit` | nothing | `l4` |
| `Other`, anything else | nothing | `l4` |

- **The server name is lowercased** before it is set, so the access log, the processor's `connection.requested_server_name` and the chain matcher see one spelling. With the stock inspectors on Envoy 1.40.2 the access log shows it lowercase too; the filter doesn't rely on that. The leaf itself comes from the SNI in the handshake (the `sni` certificate mapper reads BoringSSL's, not the filter's); the CA lowercases names, so every spelling gets the same leaf.
- **TLS-looking first bytes don't reach L4.** A record the classifier refuses (not a ClientHello, malformed, a duplicate extension, more than 64 records) is closed. Envoy's `tls_inspector` sends such bytes to L4, which forwards them uninspected. This holds for bytes that arrive within the listener filter timeout only: a client that sends nothing for more than 1 s and then a ClientHello goes to L4, as it does with the stock inspectors.
- **The listener filter timeout still applies** (`listener_filters_timeout` 1 s, `continue_on_listener_filters_timeout`). When it fires, Envoy goes on with what the filter has set so far; the filter gets no callback. A client that sent nothing goes to L4, as before. A client that started a TLS record already has transport protocol `tls`, so it goes to the TLS chain, not L4. It has no requested server name, though: the processor's Host check falls back to the DNS and destination check, and the access log shows `sni` null. The filter counts these in `sniff_tls_timeout` when it is dropped without a verdict; the count reaches Envoy's stats on the next accepted connection.
- **HTTP past the classifier's limits goes to the HTTP chain, never L4.** Many servers take request lines over 8 KiB (Envoy's connection manager takes 60 KiB of headers by default), so sending such a line to L4 would skip `ext_proc` for that connection. On the HTTP chain the connection manager parses it with its own limits: within them the request goes through `ext_proc` as usual; past them it answers 431 or 400 itself and nothing reaches the upstream.
- **A PROXY header goes to L4**, as soon as the header is whole. Neither the TLS chain nor the HTTP chain can take it: the TLS chain would fail the handshake on the header bytes, and without Envoy's `proxy_protocol` listener filter nothing strips it. The filter could drain it off the socket, as it drains CR/LF, but then the gateway's own connection to the server carries no header, and a server that requires one refuses it, so draining breaks the legitimate case while adding nothing. Closing it instead would block audited pods, which only record. On L4, `late_bytes` judges the bytes after the header by the pod's mode: TLS or HTTP behind it is flagged in audit and reset in enforce, anything else passes with the header, as before. Routing at the header also keeps a server-first protocol behind PROXY from waiting out the listener filter timeout. A header cut short waits, like any undecided bytes.
- **Lenient request lines go to the HTTP chain.** The connection manager parses them with its own rules: a form it takes goes through `ext_proc` as usual; one it refuses gets a 400 from it, and nothing reaches the upstream. HTTP/0.9 lines set application protocol `http/1.0`.
- **Server-first destinations** pay the 1 s wait once. In `on_accept`, `known_server_first` looks the pod's address and the original destination up in the server-first cache (see "Server-first learning"). A known pair skips the wait: the connection goes to L4 at once, counted in `sniff_l4`, and `late_bytes` checks its first bytes there.
- **Counters**: `sniff_tls`, `sniff_http` (h2c included), `sniff_l4`, `sniff_tls_denied`, `sniff_tls_timeout`, `sniff_nosni`, `sniff_nosni_callout` and `sniff_nosni_refused`, and the histogram `sniff_nosni_callout_ms`, under Envoy's dynamic-module stats namespace. Denied connections are logged at debug only, so a pod can't flood Envoy's log; the counter is the signal.

### No SNI

A ClientHello with no SNI leaves Envoy's on-demand certificate no name to pick a leaf by. With a `nosni` block in its config, the filter names such a connection after its original destination, and the node controller adds a chain for that name. The node controller's side, and the rules for those chains, are in `docs/features/node-controller.md` ("No SNI: a chain per destination").

```json
{"nosni": {"cluster": "node_controller", "timeout_ms": 750, "cache_ms": 10000, "refused_ms": 2000}}
```

`cluster` is the node controller's bootstrap cluster. `timeout_ms` bounds the callout (1 to 60,000); the node controller sets it to 3/4 of the listener filter timeout. `cache_ms` is how long a confirmed chain is used without asking again (at most an hour; the node controller sends `-nosni-cache`, 10,000 by default). The node controller checks the same bounds at start (`sniffConfig`), so a bad flag combination fails there rather than as a NACKed listener. `refused_ms` is how long a pod's connections to a destination are closed without asking after the cap refused it (at most a minute; 2,000, also when absent).

1. The destination is the connection's local address, which `original_dst` restored. `wire::nosni::destination` takes it, and refuses an unspecified, multicast or broadcast address and port 0. With no usable destination the socket is closed.
2. `wire::nosni::server_name` makes the name: `ip-a-b-c-d-pPORT.nosni.invalid`, or `ip6-<RFC 5952 address, ':' as '-'>-pPORT.nosni.invalid`, with an IPv4-mapped address in the IPv4 form. The Go side (`internal/nosni`) makes the same names. Both test suites read the vectors in `modules/wire/testdata/nosni-names.txt`.
3. If the name was confirmed less than `cache_ms` ago, the filter sets it as the requested server name and continues. The confirmed names are process-wide, not per listener config, because every listener update builds a new config. They are bounded at 4,096; past that the expired ones go, then all of them, which only costs callouts.
4. If the node controller answered 429 for this pod (the remote address) and destination less than `refused_ms` ago, the filter closes the socket. Otherwise it sets transport protocol `tls` and the ALPN list, and sends `POST /v1/nosni-chains` with `{"destination":"ip:port","source":"<pod ip>","timeout_ms":<n>}` (IPv6 bracketed) to `cluster`. `timeout_ms` is the budget: `timeout_ms` from the settings less the time since Envoy accepted the socket, since the listener filter timeout runs from accept; with nothing left the socket is closed. `pending` is set before the callout is sent and cleared if it is not. Then the filter returns `StopIteration` and holds the socket. Bytes that arrive while it holds the socket change nothing.
5. On a 200 whose body names the same server name (`{"serverName":...}`), the filter records the name as confirmed, sets it, and continues the filter chain; Envoy then picks the new chain for it. On a 200 naming another name, any other status, a reset, a callout that could not be sent, or a callout timeout (Envoy answers 504), the filter closes the socket and counts `sniff_nosni_refused`; a 429 also starts the `refused_ms` wait for that pod and destination. A held socket dropped before any answer (the client left, or Envoy's timeout fired) is counted in `sniff_nosni_refused` on the next accept. `sniff_nosni_callout_ms` records how long each callout took.

If Envoy's listener filter timeout fired first, the socket would go on with transport `tls` and no name, and the TLS chain would refuse its handshake; the budget counted from accept keeps the filter's decision ahead of that timeout. A client SNI under `.nosni.invalid`, with or without a trailing dot, is closed, so that only the filter names a connection in that namespace.

**Panics in the callout answer.** `CatchUnwind` closes the socket on a panic, but it does not end the held filter chain, so Envoy would keep the socket until its timeout. The callout handler catches its own panics and also continues the chain with `false`, which releases the socket. With `panic-trigger`, a callout answer with the header `x-sandbox-gateway-panic` panics; a unit test drives it through the `CatchUnwind` the config builds.

**Panics.** The SDK catches a panic at every exported entry point, but on its own it returns `StopIteration` and leaves the socket open. Envoy would then send it on at the timeout. So each connection's filter is wrapped in the SDK's `CatchUnwind`, which closes that socket and poisons the filter; other connections and Envoy keep running. The `panic-trigger` feature makes a connection that starts with `SANDBOX-GATEWAY-PANIC` panic in `on_data`. The integration test's image is built with it, the shipped image without it, and the image job checks that the shipped `.so` doesn't contain the trigger bytes (`black_box` keeps them in the binary when the feature is on).

**Turning it on.** The default, `-listener-filter=stock`, renders Envoy's `tls_inspector` and `http_inspector` with the same chains, matcher and timeout, and works on any Envoy image. The module needs the gateway's Envoy image: stock Envoy refuses a listener that names it, and the redirect listener would be missing while the health listener still answers. So `module` is opt-in. The chart runs stock `envoyproxy/envoy:v1.40.2` today; it switches to the gateway's Envoy image and `-listener-filter=module` together, once that image is published. Going back is `-listener-filter=stock`. The node controller logs the mode at start.

## The late_bytes network filter

The node controller puts it on the L4 chains when started with `-listener-filter=module`, as `sandbox_gateway.late_bytes`, before `tcp_proxy`. There are two such chains, `l4-audit` and `l4-enforce`, and the filter's config is the mode: the bytes `audit` or `enforce` (a `google.protobuf.StringValue`). It refuses any other config. The listener's matcher sends each pod's L4 connections to the chain of its mode, which comes from the node view's policies: a pod is enforced when any policy that applies to it is in enforce mode, or has an `http` deny rule with `mode: enforce` (the evaluator honours a rule's own mode; an enforce allow rule blocks nothing). A mode change moves the pod in the matcher, so it drains nothing; the chains themselves never change. See `docs/features/node-controller.md`.

A connection lands on L4 when `sniff` saw bytes that are neither TLS nor HTTP, when the client sent nothing before the listener filter timeout, or when the server-first cache let it skip the wait. In the last two cases `sniff` never saw the client's bytes, and a TLS or HTTP client there would pass through `tcp_proxy` uninspected. `late_bytes` closes that gap. It feeds the client's bytes to `wire::late::FirstBytes`, which calls `wire::classify` until the first bytes decide (at most `MAX_FIRST_BYTES`, 17,244: `sniff`'s peek plus `MAX_PROXY`). `FirstBytes` skips classifying while `classify`'s last `Need(n)` is not met, so a ClientHello read in small pieces costs linear time. Once only a request line can decide (any PROXY headers and CR/LF behind it, and the bytes no longer a TLS record or the h2 preface), it keeps the parser's state and parses each read's new bytes only, so a request line sent a byte at a time costs linear time too (a test counts the bytes classified on a 16 KiB dribble). The verdict, on the bytes after any PROXY headers:

| First client bytes | `late_proto` | Audit | Enforce |
|---|---|---|---|
| A ClientHello; bytes that start a TLS record (after any CR/LF: 0x16, then 3, then a minor of at most 4, as far as they have arrived), since a record the classifier refuses may still be one a TLS server takes; or an SSLv2-format ClientHello header (length with the top bit set, type 1, version 3.0 to 3.4) | `tls` | recorded, passed on | recorded, connection reset |
| An HTTP/1 request line, after up to 16 CR/LF, or one past the classifier's limits | `http` | recorded, passed on | recorded, connection reset |
| The HTTP/2 preface | `h2c` | recorded, passed on | recorded, connection reset |
| A PROXY header past its limit, or a v1 header ended by a bare LF | `proxy` | recorded, passed on | recorded, connection reset |
| Anything else | none | passed on | passed on |

- **0x16 alone is not TLS.** A MongoDB message of 278 bytes starts `16 01 00 00`: once the second byte is there and is not 3, or the third is over 4, the bytes are other (and `sniff` sends them to L4 rather than closing them). `wire::looks_tls` is the one rule both filters use. Bytes that may still become a TLS record header or an SSLv2 header (fewer than their 3 or 5 bytes, all consistent) wait for them, in both filters, so a verdict never depends on how the bytes were split. The cost: a binary protocol whose client sends one to four bytes with the top bit set and then waits for an answer pays `sniff`'s 1 s wait and, in enforce, the 3 s hold before they go on.
- **Only the client's first bytes are judged.** Once they decide, later bytes aren't looked at. A STARTTLS exchange (`EHLO`, `STARTTLS`, then a ClientHello after the server's answer) is not flagged, because its first bytes are `EHLO`. A ClientHello sent as the client's first bytes is flagged even after a server greeting.
- **Recorded** means the dynamic metadata `sandbox_gateway:late_proto` is set, which the L4 access log prints as `late_proto`, and the counter `late_bytes_tls`, `late_bytes_http` (h2c included) or `late_bytes_proxy` goes up. The filter logs at debug only, so a pod can't flood Envoy's log; the access log line is written for every L4 connection anyway.
- **Enforce holds undecided bytes.** While the first bytes could still become a ClientHello or a request line, the filter returns `StopIteration`, so `tcp_proxy` forwards none of them. When they decide, it resets the connection (`AbortReset`, details `late_bytes_tls`, `late_bytes_http` or `late_bytes_proxy`, counted in `late_bytes_reset`) or passes everything held on. After a reset every later read stops there too.
- **A hold lasts at most 3 s (`HOLD`).** A client's first flight arrives within an RTT; 3 s also covers one retransmission at the initial 1 s RTO, with room. When the hold runs out, bytes that are TLS or HTTP so far (as at end of stream, below: `GET /x`, a lone 0x16) are reset. Anything else (`ruok`, a ZooKeeper four-letter word) is passed on, but not decided: later reads go through as in audit, still fed to `FirstBytes`, and the connection is reset as soon as the bytes so far become TLS, HTTP or h2c. So `GET`, a pause past the hold, then ` / HTTP/1.1…` is reset before the rest of the line reaches the upstream, and so are empty lines then a request line, or one high-bit byte then the rest of an SSLv2 hello. This ends at `MAX_FIRST_BYTES` or the first verdict. The SDK has no timers, so one module thread keeps the deadlines and fires each through the connection's scheduler (`new_scheduler`, `on_scheduled`); a connection already closed makes that a no-op. If that thread panics it is marked dead and no more deadlines are queued: held bytes then wait for more bytes or the idle timeout, and the module logs this once. `tcp_proxy`'s `idle_timeout` is set to Envoy's default of 1 h, explicitly.
- **Audit never holds.** It keeps its own copy of the undecided bytes (up to `MAX_FIRST_BYTES`), lets each read through, and records the verdict when it comes.
- **End of stream** (or the hold deadline) decides with what came: bytes that start a TLS record count as `tls`; a valid request line cut after its method and the space (`GET /x`, `GET /x HTTP/1.0`) counts as `http`, since no other protocol starts that way and stops, and calling it other would let a client wait out the hold and then finish the line uninspected; anything else is other.
- **Known gap: in enforce, the upstream connect happens.** `tcp_proxy` connects to the original destination when the connection is accepted, before any client byte arrives (server-first protocols need that). The reset comes later: no client byte reaches the upstream, but the TCP connection to it was made and is then closed. Holding the connect until the first bytes decide would make server-first protocols wait for a client that is waiting for them.
- **Panics.** Each connection's filter is wrapped in the SDK's `CatchUnwind`: a panic closes that connection (`FlushWrite`) and poisons the filter. With the `panic-trigger` feature, client bytes that start with `SANDBOX-GATEWAY-PANIC` panic in `on_read`.
- **Shutdown**: a deadline that fires while Envoy tears its workers down would commit to a dispatcher being destroyed. The SDK asks modules to quiesce such threads, but its only shutdown hook belongs to bootstrap extensions, which would need an entry in Envoy's bootstrap. So this is accepted: deadlines are at most 3 s away and are dropped silently for closed connections, and the race has not been seen.
- **Counters**: `late_bytes_tls`, `late_bytes_http`, `late_bytes_proxy`, `late_bytes_reset` and `late_bytes_server_first`. Both chains define the same names, so each counts across modes.

## Server-first learning

When the server writes before the client has sent anything, `late_bytes` sets `sandbox_gateway:server_first` (the access log's `server_first`) and counts `late_bytes_server_first`. If that write comes within 1 s (`SERVER_FIRST_WINDOW`) of the connection reaching the chain, it also stores the pair (pod address, original destination address and port) in the server-first cache, `server_first.rs`. Both addresses are kept canonical, an IPv4-mapped one as IPv4, so a pair learned in one form is known in the other, and an IPv6 pair is a pair like any other. `sniff` reads the same cache in `on_accept`. Both run in the one module Envoy loads (`do_not_close`), so the cache is shared by every worker and survives listener updates; it lives in memory and starts empty when Envoy restarts.

- **Only a greeting teaches.** A greeting comes within an RTT of the connect. A server that answers an idle client later (HAProxy, Node and Apache send `408` after their own request timeouts, seconds or minutes in) does not count: a preconnected client that sent nothing would otherwise teach the pair, and every prompt request on it would then skip `sniff` and be reset in enforce.
- **A TLS or HTTP verdict forgets the pair.** When `late_bytes` flags a connection, its pair is removed, so the pod's next connection there waits for its bytes again and reaches the TLS or HTTP chain. A wrongly learned pair costs at most one connection (reset in enforce, flagged in audit), not 10 minutes.
- **Bounded.** At most 4,096 pairs (`CAP`), and at most 64 per pod (`PER_POD`), so no pod can fill the cache; a pod at its quota loses its own oldest pair. Each entry expires 10 minutes (`TTL`) after it was last learned. A server-first connection learns its pair again only when the entry has less than half its TTL left, so the write lock is taken at most about twice per TTL per pair. When the cache is full, the pair learned longest ago goes. That is a queue in learning order, with stale entries skipped and the queue rebuilt once it reaches four times the cap, so eviction costs O(log n) amortized under the write lock (O(1) per pop, plus the occasional sort of the rebuild). A lookup takes a read lock.
- **Keys are per pod.** One pod's connections can only teach entries for its own address.
- **Entries expire by TTL; the pod set is not pushed.** When a pod leaves, its entries stay until they expire or are forgotten. A pod that later gets the same address skips the wait for those destinations; if its client there is TLS or HTTP, that first connection is flagged (and reset in enforce) and the pair is forgotten. Pushing the live pod set would need a channel from the node controller into the module. As filter config it would change the L4 chains on every pod change, and a changed chain drains its connections.
- **What learning changes.** A skipped wait sends the connection to L4 instead of letting `sniff` route it, so a TLS or HTTP client on a learned pair is judged by `late_bytes` instead of reaching its chain: flagged in audit (and passed on uninspected, as any late client is), reset in enforce. The verdict forgets the pair, so this happens once. A STARTTLS after a greeting passes either way: a client that waits out the timeout gets the same L4 chain and the same verdict.

## Build, test and fuzz

You need Docker. The commands mount `modules/` into the official Rust image. The Envoy SDK's build script runs bindgen, which needs libclang, and the image doesn't have it:

```bash
docker run --rm -v "$PWD/modules:/src" -w /src rust:1.97.1-bookworm sh -c '
  apt-get update -qq && apt-get install -y -qq libclang-dev >/dev/null &&
  cargo fmt --check &&
  cargo clippy --locked --workspace --all-targets --all-features -- -D warnings &&
  cargo test --locked --workspace --all-features'
```

The `filters` unit tests run outside Envoy: they drive the filter through the SDK's mocks, and `lib.rs` stubs the two host log callbacks the SDK's panic guard links against. `--all-features` adds the panic tests.

Fuzzing needs nightly and `cargo-fuzz`. CI pins both (`FUZZ_TOOLCHAIN` and `CARGO_FUZZ_VERSION` in `.github/workflows/modules.yaml`). Pass a scratch corpus directory first, so new inputs don't land in the committed seeds:

```bash
docker run --rm -v "$PWD/modules:/src" -w /src rust:1.97.1-bookworm sh -c '
  rustup toolchain install nightly-2026-11-26 --profile minimal &&
  cargo +nightly-2026-11-26 install cargo-fuzz --locked --version 0.13.2 &&
  mkdir -p /tmp/corpus &&
  cargo +nightly-2026-11-26 fuzz run classify /tmp/corpus fuzz/corpus/classify -- -max_total_time=300 -max_len=24576'
```

The `late` target runs the same way with `fuzz/corpus/late`.
The `nosni` target runs the same way (`fuzz run nosni /tmp/corpus-nosni fuzz/corpus/nosni -- -max_len=256`). It feeds `wire::nosni::destination` any string and port, and `server_name` any IPv4 or IPv6 address. It checks that an accepted destination names itself again, that every name is a lowercase DNS name inside the namespace (at most 253 bytes, labels of at most 63, no label starting or ending with `-`), and that only an IPv4 address, or one mapped to it, takes the IPv4 form.

A crash leaves its input in `modules/fuzz/artifacts/classify/`. To replay it: `cargo +nightly-2026-11-26 fuzz run classify <file>`.

The `classify` target checks more than "no panic":
- It feeds the input the way a caller would, waiting for each `Need(n)`. The caller must reach the same verdict as a call on the whole input, and never wait past the end of a decided input.
- For inputs up to 1 KiB it classifies every prefix. It finds the first prefix with a verdict, checks that no earlier `Need(n)` reaches past it, and that every later prefix gets the same verdict.
- Longer inputs get the same check at 16 prefixes, against the input's length instead of the exact decision point.
- It runs all of that again on the input behind a v1 header, a v2 header and both stacked. When the input starts with no header of its own, the verdict behind each one must equal the verdict alone.

The `late` target takes its first byte as a seed for read sizes and the rest as the client's bytes:
- One feed of the whole input decides exactly when `classify` does.
- Reads of varying sizes reach the same verdict as one feed, and that verdict needs no byte past the read that decided it. A verdict sticks.
- Bytes whose first byte after any CR/LF is 0x16 never end as other.
- The seed's top two bits put no PROXY header, a v1, a v2, or both stacked in front of the client's bytes. Behind a header, the client's bytes reach the same verdict, and the same finish, as alone.

To build the Envoy image (add `--build-arg MODULE_FEATURES=filters/panic-trigger` for a test image):

```bash
docker build -f build/envoy/Dockerfile -t sandbox-gateway-envoy .
```

## Seed inputs

`modules/wire/testdata/*.bin` are ClientHellos captured from Go 1.25's `crypto/tls`, each one TLS record:

| File | What it is |
|---|---|
| `go-pq-h2.bin` | TLS 1.3 with the X25519MLKEM768 key share, SNI `api.example.com`, ALPN `h2`, `http/1.1`. 1,521 bytes. |
| `go-tls12-http11.bin` | TLS 1.2 only, SNI `example.org`, ALPN `http/1.1`. |
| `go-nosni.bin` | An IP address as the server name, so no SNI, and no ALPN. |

The tests split these into records of many sizes. They also build a Chrome-shaped ClientHello (GREASE, a post-quantum key share, ECH GREASE, padding) of about 1.9 KiB. `modules/fuzz/corpus/classify` holds the captures, split copies of them, and HTTP/1, h2 and CRLF-prefixed samples.

## CI

`.github/workflows/modules.yaml` runs on changes under `modules/`, `build/envoy/` or `cmd/envoy-netns-launch/` (the Envoy image builds the launcher):
- **Rust fmt, clippy and tests**: `cargo fmt --check`, `cargo clippy -D warnings` with and without features, and `cargo test` with all features, on Rust 1.97.1. The job installs libclang for the SDK's bindgen.
- **Fuzz classify**, **Fuzz late** and **Fuzz nosni**: 3, 3 and 1 minutes per PR, and 30, 30 and 5 nightly. `nosni` runs with `-max_len=256`, the others with 24,576 (the matrix in `modules.yaml`).
- **Envoy image with modules**: builds `build/envoy/Dockerfile` for amd64 and arm64, then runs the amd64 image without `SYS_ADMIN`: `envoy --version`, `envoy-netns-launch -- --version` refusing with `cannot raise CAP_SYS_ADMIN`, the module directory, `envoy --mode validate` on a listener with the `sniff` filter and its `nosni` settings and a chain with `late_bytes`, and a check that the shipped module has no panic trigger. The modules compile in `ubuntu:22.04` pinned to the digest Envoy v1.40.2's image is built from. That makes them link against the glibc Envoy runs with (2.35). The image is built, not pushed.

The integration test (`test/integration/run.sh`, in `pr-created.yaml`) runs the gateway's Envoy image built with the panic trigger, and the node controller with `-listener-filter=module`. In both modes it checks that a 9 KiB request line reaches the HTTP chain and not L4 (the stock `http_inspector` reads up to 64 KiB). With the module only, it checks: CR/LF before a request line reaches the HTTP chain; a request line with runs of blanks reaches the HTTP chain, not L4; a 1.6 KiB ClientHello split over four records and writes gets its leaf; a mixed-case SNI is logged lowercase and gets the same leaf as the lowercase name; a TLS record that is not a ClientHello is closed and not logged on L4; a ClientHello that stalls past the timeout is closed by the TLS chain's handshake timeout, not L4, and counted in `sniff_tls_timeout`; and a panic closes its own connection fast, while a held TLS connection and new calls keep working. `LISTENER_FILTER=stock test/integration/run.sh` runs the stock inspectors instead; it skips the module-only checks (CR/LF, malformed TLS, stalled hello, panic, late bytes) and runs the rest, split hello and mixed-case SNI included.
The no-SNI checks are listed in `docs/features/node-controller.md`.

### Integration: late bytes

`test/l4upstream` stands for the L4 destinations at a fixed address: a server-first service on port 25 (an SMTP-like greeting, STARTTLS included) and an echo on 6379. It logs the bytes it received on every connection. Four more pods in `test/integration/node.yaml` go there: `sf-pod` (audit) and `sf-enforce-pod` (enforce) to port 25, `l4-audit-pod` (audit) and `l4-enforce-pod` (enforce) to 6379. With the module only:

| Rule | Check |
|---|---|
| Server-first learning | the first connection to port 25 gets the greeting after 0.9 s or more (the listener filter timeout); the second in under 300 ms. Its access log line shows `l4-audit` and `server_first: true`, and `late_bytes_server_first` counts |
| STARTTLS | greeting, `STARTTLS`, the answer, then a ClientHello: the upstream receives the hello, and the access log has no `late_proto` |
| Echo untouched | `PING` from the audited and the enforced pod comes back, with no `late_proto`, on `l4-audit` and `l4-enforce` |
| Audit | a ClientHello of about 1.6 KiB in four records, and a request line, each sent 1.5 s after connecting: both are echoed back, both are logged with `late_proto` `tls` and `http`, and the upstream receives bytes on both |
| Enforce | the same from the enforced pod: both connections are reset with no byte read, both are logged with `late_proto` on `l4-enforce`, `late_bytes_reset` counts them, and the upstream logs connections (the known gap) that received 0 bytes |
| A learned pair, then TLS | an enforced pod teaches port 25, then sends a ClientHello there: that one connection is reset on `l4-enforce` with `late_proto` `tls`, and the next ClientHello gets a ServerHello (the verdict forgot the pair) |
| The hold deadline | from the enforced pod, 1.5 s after connecting: `ruokok` (no line end) is echoed back 4 to 8 s in, and `GET /cut` is reset 4 to 8 s in. `GET`, a 3.5 s pause, then ` / HTTP/1.1…` is reset; the upstream receives exactly the 3 bytes `GET` |
| 0x16 that is not TLS | `16 01 00 00 2a 00 00 00` (a MongoDB message header) is echoed back unflagged |
| PROXY and lenient HTTP, audit | a PROXY v1 line and a ClientHello in one write (`sniff` routes it to L4 at once), and `GET  /lenient HTTP/1.1` (two spaces) 1.5 s after connecting: both are echoed back, logged with `late_proto` `tls` and `http`, and the upstream receives bytes on both |
| PROXY and lenient HTTP, enforce | the same from the enforced pod: both are reset with no byte read, logged on `l4-enforce`, and the upstream receives 0 bytes. A v1 header ended by a bare LF (`PROXY UNKNOWN\nx\r\n`) then a ClientHello is reset with `late_proto` `proxy`, the upstream receiving 0 bytes. The negative control, a PROXY line then `PING`, is echoed back with no `late_proto` |
| Panic | a late `SANDBOX-GATEWAY-PANIC` is closed with no answer, Envoy logs the caught panic, and the next echo works |
| A mode change drains nothing | an echo connection from the audited pod pings every 0.5 s while the node controller restarts on a view with that pod in enforce: `listener_in_place_updated` rises while the connection is open, `total_filter_chains_draining` is 0, every ping comes back. The pod's next late request is reset on `l4-enforce` |
