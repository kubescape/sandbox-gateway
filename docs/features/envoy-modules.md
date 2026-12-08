---
type: reality
status: active
owner: jnathangreeg
scope: repo
---

# Envoy modules

The gateway's own Envoy code is written in Rust and loaded as Envoy dynamic modules. It lives in `modules/`, a Cargo workspace, and ships in an image built from Envoy's official one (`build/envoy/Dockerfile`).

The workspace holds two crates. `wire` classifies the first bytes a client sends, and makes the server names for ClientHellos with no SNI. `filters` builds the module Envoy loads, `libsandbox_gateway.so`, with one listener filter so far: `sniff`, which uses `wire` to replace Envoy's `tls_inspector` and `http_inspector` on the redirect listener, and gives a ClientHello with no SNI a chain of its own.

## Why Rust

A module runs inside Envoy, on traffic from the sandboxed pods. A panic that escapes a module aborts Envoy and takes down every pod's egress on the node. The Go SDK also passes Go pointers to C, which Envoy only tolerates with `GODEBUG=cgocheck=0`. The Rust SDK wraps each entry point in `catch_unwind`, so the module crates build with `panic = "unwind"` (set in the workspace profile) and a panic closes one connection, not the node.

## Layout

| Path | What it is |
|---|---|
| `modules/Cargo.toml` | The workspace. `[workspace.dependencies]` pins Envoy's Rust SDK (`envoy-proxy-dynamic-modules-rust-sdk`) to the git tag `v1.40.2`, the Envoy release the gateway runs. Module crates take it with `workspace = true`. |
| `modules/rust-toolchain.toml` | Rust 1.97.1, the version Envoy v1.40.2 builds its own Rust with. |
| `modules/filters` | The module, a `cdylib` named `sandbox_gateway`. Clippy denies indexing and unchecked arithmetic here too. The feature `panic-trigger` exists for the tests only (see below). It reads its settings with `serde_json`. |
| `modules/wire` | The classifier, and `wire::nosni`, the made-up server names. No Envoy dependency, no `unsafe`, and clippy denies indexing and unchecked arithmetic in it, so out-of-bounds reads and overflows are compile errors rather than panics. |
| `modules/fuzz` | The `cargo-fuzz` targets `classify` and `nosni` and their seed corpora. A workspace of its own, since it builds with nightly and sanitizer flags. |
| `build/envoy/Dockerfile` | `envoyproxy/envoy:v1.40.2` with every `lib*.so` the workspace builds under `/usr/local/lib/envoy/modules`, which is `ENVOY_DYNAMIC_MODULES_SEARCH_PATH`. The builder has clang and libclang, which the SDK's build script needs for bindgen. |

## The classifier

`wire::classify(buf)` looks at the bytes a client sent first and returns one of:

| Result | When |
|---|---|
| `Tls { sni, alpn }` | A well-formed TLS ClientHello. `sni` is its `host_name`, `alpn` its protocol names in order. |
| `Http { method, version }` | A well-formed HTTP/1.0 or HTTP/1.1 request line. |
| `H2Preface` | The full 24-byte HTTP/2 preface (h2 with prior knowledge). |
| `HttpOverLimit` | HTTP/1 the classifier stops reading: a valid request-line prefix of `MAX_REQUEST_LINE` bytes with no end, or more than `MAX_LEADING_CRLF` leading CR/LF bytes. |
| `Need(n)` | Undecided. No verdict is possible before `n` more bytes arrive. |
| `Other` | Anything else, including malformed TLS or HTTP. |

It is a pure function: no state between calls and no I/O, and its work is linear in the input. The caller keeps the bytes and calls again when more arrive. Every undecided state is bounded: at most 16 leading CR/LF bytes, 64 TLS records (about 16.7 KiB on the wire) or an 8 KiB request line, then a verdict: `Other` for TLS, `HttpOverLimit` for HTTP/1.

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

**HTTP/1.** The request line is `method SP target SP HTTP/1.x`, ended by CRLF or a bare LF, and it must end within `MAX_REQUEST_LINE` (8,192) bytes. The method is any RFC 9110 token of up to 32 characters, the same alphabet as Envoy's `http_inspector`, so WebDAV and other extension methods count as HTTP. The target is any run of bytes other than a space, a control character or DEL. Other versions, including `HTTP/2.0` on a request line, are `Other`.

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
| `Other`, anything else | nothing | `l4` |

- **The server name is lowercased** before it is set, so the access log, the processor's `connection.requested_server_name` and the chain matcher see one spelling. With the stock inspectors on Envoy 1.40.2 the access log shows it lowercase too; the filter doesn't rely on that. The leaf itself comes from the SNI in the handshake (the `sni` certificate mapper reads BoringSSL's, not the filter's); the CA lowercases names, so every spelling gets the same leaf.
- **TLS-looking first bytes don't reach L4.** A record the classifier refuses (not a ClientHello, malformed, a duplicate extension, more than 64 records) is closed. Envoy's `tls_inspector` sends such bytes to L4, which forwards them uninspected. This holds for bytes that arrive within the listener filter timeout only: a client that sends nothing for more than 1 s and then a ClientHello goes to L4, as it does with the stock inspectors.
- **The listener filter timeout still applies** (`listener_filters_timeout` 1 s, `continue_on_listener_filters_timeout`). When it fires, Envoy goes on with what the filter has set so far; the filter gets no callback. A client that sent nothing goes to L4, as before. A client that started a TLS record already has transport protocol `tls`, so it goes to the TLS chain, not L4. It has no requested server name, though: the processor's Host check falls back to the DNS and destination check, and the access log shows `sni` null. The filter counts these in `sniff_tls_timeout` when it is dropped without a verdict; the count reaches Envoy's stats on the next accepted connection.
- **HTTP past the classifier's limits goes to the HTTP chain, never L4.** Many servers take request lines over 8 KiB (Envoy's connection manager takes 60 KiB of headers by default), so sending such a line to L4 would skip `ext_proc` for that connection. On the HTTP chain the connection manager parses it with its own limits: within them the request goes through `ext_proc` as usual; past them it answers 431 or 400 itself and nothing reaches the upstream.
- **Server-first destinations** still pay the 1 s wait. `known_server_first` in `sniff.rs` is where a cache of (pod, destination) pairs that the server spoke first on will let `on_accept` skip it; today it always says no.
- **Counters**: `sniff_tls`, `sniff_http` (h2c included), `sniff_l4`, `sniff_tls_denied`, `sniff_tls_timeout`, `sniff_nosni`, `sniff_nosni_callout` and `sniff_nosni_refused`, and the histogram `sniff_nosni_callout_ms`, under Envoy's dynamic-module stats namespace. Denied connections are logged at debug only, so a pod can't flood Envoy's log; the counter is the signal.

### No SNI

A ClientHello with no SNI leaves Envoy's on-demand certificate no name to pick a leaf by. With a `nosni` block in its config, the filter names such a connection after its original destination, and the node controller adds a chain for that name. The node controller's side, and the rules for those chains, are in `docs/features/node-controller.md` ("No SNI: a chain per destination").

```json
{"nosni": {"cluster": "node_controller", "timeout_ms": 750, "cache_ms": 10000, "refused_ms": 2000}}
```

`cluster` is the node controller's bootstrap cluster. `timeout_ms` bounds the callout (1 to 60,000); the node controller sets it to 3/4 of the listener filter timeout. `cache_ms` is how long a confirmed chain is used without asking again (at most an hour; the node controller sends `-nosni-cache`, 10,000 by default). The node controller checks the same bounds at start (`sniffConfig`), so a bad flag combination fails there rather than as a NACKed listener. `refused_ms` is how long a pod's connections to a destination are closed without asking after the cap refused it (at most a minute; 2,000).

1. The destination is the connection's local address, which `original_dst` restored. `wire::nosni::destination` takes it, and refuses an unspecified, multicast or broadcast address and port 0. With no usable destination the socket is closed.
2. `wire::nosni::server_name` makes the name: `ip-a-b-c-d-pPORT.nosni.invalid`, or `ip6-<RFC 5952 address, ':' as '-'>-pPORT.nosni.invalid`, with an IPv4-mapped address in the IPv4 form. The Go side (`internal/nosni`) makes the same names. Both test suites read the vectors in `modules/wire/testdata/nosni-names.txt`.
3. If the name was confirmed less than `cache_ms` ago, the filter sets it as the requested server name and continues. The confirmed names are process-wide, not per listener config, because every listener update builds a new config. They are bounded at 4,096; past that the expired ones go, then all of them, which only costs callouts.
4. If the node controller answered 429 for this pod (the remote address) and destination less than `refused_ms` ago, the filter closes the socket. Otherwise it sets transport protocol `tls` and the ALPN list, and sends `POST /v1/nosni-chains` with `{"destination":"ip:port","source":"<pod ip>","timeout_ms":<n>}` (IPv6 bracketed) to `cluster`. `timeout_ms` is the budget: `timeout_ms` from the settings less the time since Envoy accepted the socket, since the listener filter timeout runs from accept; with nothing left the socket is closed. `pending` is set before the callout is sent and cleared if it is not. Then the filter returns `StopIteration` and holds the socket. Bytes that arrive while it holds the socket change nothing.
5. On a 200 whose body names the same server name (`{"serverName":...}`), the filter records the name as confirmed, sets it, and continues the filter chain; Envoy then picks the new chain for it. On a 200 naming another name, any other status, a reset, a callout that could not be sent, or a callout timeout (Envoy answers 504), the filter closes the socket and counts `sniff_nosni_refused`; a 429 also starts the `refused_ms` wait for that pod and destination. A held socket dropped before any answer (the client left, or Envoy's timeout fired) is counted in `sniff_nosni_refused` on the next accept. `sniff_nosni_callout_ms` records how long each callout took.

If Envoy's listener filter timeout fired first, the socket would go on with transport `tls` and no name, and the TLS chain would refuse its handshake; the budget counted from accept keeps the filter's decision ahead of that timeout. A client SNI under `.nosni.invalid`, with or without a trailing dot, is closed, so that only the filter names a connection in that namespace.

**Panics in the callout answer.** `CatchUnwind` closes the socket on a panic, but it does not end the held filter chain, so Envoy would keep the socket until its timeout. The callout handler catches its own panics and also continues the chain with `false`, which releases the socket. With `panic-trigger`, a callout answer with the header `x-sandbox-gateway-panic` panics; a unit test drives it through the `CatchUnwind` the config builds.

**Panics.** The SDK catches a panic at every exported entry point, but on its own it returns `StopIteration` and leaves the socket open. Envoy would then send it on at the timeout. So each connection's filter is wrapped in the SDK's `CatchUnwind`, which closes that socket and poisons the filter; other connections and Envoy keep running. The `panic-trigger` feature makes a connection that starts with `SANDBOX-GATEWAY-PANIC` panic in `on_data`. The integration test's image is built with it, the shipped image without it, and the image job checks that the shipped `.so` doesn't contain the trigger bytes (`black_box` keeps them in the binary when the feature is on).

**Turning it on.** The default, `-listener-filter=stock`, renders Envoy's `tls_inspector` and `http_inspector` with the same chains, matcher and timeout, and works on any Envoy image. The module needs the gateway's Envoy image: stock Envoy refuses a listener that names it, and the redirect listener would be missing while the health listener still answers. So `module` is opt-in. The chart runs stock `envoyproxy/envoy:v1.40.2` today; it switches to the gateway's Envoy image and `-listener-filter=module` together, once that image is published. Going back is `-listener-filter=stock`. The node controller logs the mode at start.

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

The `nosni` target runs the same way (`fuzz run nosni /tmp/corpus-nosni fuzz/corpus/nosni -- -max_len=256`). It feeds `wire::nosni::destination` any string and port, and `server_name` any IPv4 or IPv6 address. It checks that an accepted destination names itself again, that every name is a lowercase DNS name inside the namespace (at most 253 bytes, labels of at most 63, no label starting or ending with `-`), and that only an IPv4 address, or one mapped to it, takes the IPv4 form.

A crash leaves its input in `modules/fuzz/artifacts/classify/`. To replay it: `cargo +nightly-2026-11-26 fuzz run classify <file>`.

The `classify` target checks more than "no panic":
- It feeds the input the way a caller would, waiting for each `Need(n)`. The caller must reach the same verdict as a call on the whole input, and never wait past the end of a decided input.
- For inputs up to 1 KiB it classifies every prefix. It finds the first prefix with a verdict, checks that no earlier `Need(n)` reaches past it, and that every later prefix gets the same verdict.
- Longer inputs get the same check at 16 prefixes, against the input's length instead of the exact decision point.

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

`.github/workflows/modules.yaml` runs on changes under `modules/` or `build/envoy/`:
- **Rust fmt, clippy and tests**: `cargo fmt --check`, `cargo clippy -D warnings` with and without features, and `cargo test` with all features, on Rust 1.97.1. The job installs libclang for the SDK's bindgen.
- **Fuzz classify and nosni**: `classify` 3 minutes and `nosni` 1 minute per PR. A nightly run does 30 and 5 minutes.
- **Envoy image with modules**: builds `build/envoy/Dockerfile` for amd64 and arm64, then runs the amd64 image: `envoy --version`, the module directory, `envoy --mode validate` on a listener with the `sniff` filter and its `nosni` settings, and a check that the shipped module has no panic trigger. The modules compile in `ubuntu:22.04` pinned to the digest Envoy v1.40.2's image is built from. That makes them link against the glibc Envoy runs with (2.35). The image is built, not pushed.

The integration test (`test/integration/run.sh`, in `pr-created.yaml`) runs the gateway's Envoy image built with the panic trigger, and the node controller with `-listener-filter=module`. In both modes it checks that a 9 KiB request line reaches the HTTP chain and not L4 (the stock `http_inspector` reads up to 64 KiB). With the module only, it checks: CR/LF before a request line reaches the HTTP chain; a 1.6 KiB ClientHello split over four records and writes gets its leaf; a mixed-case SNI is logged lowercase and gets the same leaf as the lowercase name; a TLS record that is not a ClientHello is closed and not logged on L4; a ClientHello that stalls past the timeout is closed by the TLS chain's handshake timeout, not L4, and counted in `sniff_tls_timeout`; and a panic closes its own connection fast, while a held TLS connection and new calls keep working. The no-SNI checks are listed in `docs/features/node-controller.md`. `LISTENER_FILTER=stock test/integration/run.sh` runs the stock inspectors instead; it skips the module-only checks (CR/LF, malformed TLS, stalled hello, panic) and runs the rest, split hello and mixed-case SNI included.
