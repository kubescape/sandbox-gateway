---
type: reality
status: active
owner: jnathangreeg
scope: repo
---

# Envoy modules

The gateway's own Envoy code is written in Rust and loaded as Envoy dynamic modules. It lives in `modules/`, a Cargo workspace, and ships in an image built from Envoy's official one (`build/envoy/Dockerfile`).

Today the workspace holds one library crate, `wire`, which classifies the first bytes a client sends. A listener filter that uses it to replace Envoy's `tls_inspector` and `http_inspector` comes next; it will be the first crate that builds a `.so`.

## Why Rust

A module runs inside Envoy, on traffic from the sandboxed pods. A panic that escapes a module aborts Envoy and takes down every pod's egress on the node. The Go SDK also passes Go pointers to C, which Envoy only tolerates with `GODEBUG=cgocheck=0`. The Rust SDK wraps each entry point in `catch_unwind`, so the module crates build with `panic = "unwind"` (set in the workspace profile) and a panic closes one connection, not the node.

## Layout

| Path | What it is |
|---|---|
| `modules/Cargo.toml` | The workspace. `[workspace.dependencies]` pins Envoy's Rust SDK (`envoy-proxy-dynamic-modules-rust-sdk`) to the git tag `v1.40.2`, the Envoy release the gateway runs. Module crates take it with `workspace = true`. |
| `modules/rust-toolchain.toml` | Rust 1.97.1, the version Envoy v1.40.2 builds its own Rust with. |
| `modules/wire` | The classifier. No Envoy dependency, no `unsafe`, and clippy denies indexing and unchecked arithmetic in it, so out-of-bounds reads and overflows are compile errors rather than panics. |
| `modules/fuzz` | The `cargo-fuzz` target `classify` and its seed corpus. A workspace of its own, since it builds with nightly and sanitizer flags. |
| `build/envoy/Dockerfile` | `envoyproxy/envoy:v1.40.2` with every `lib*.so` the workspace builds under `/usr/local/lib/envoy/modules`, which is `ENVOY_DYNAMIC_MODULES_SEARCH_PATH`. The builder has clang and libclang, which the SDK's build script needs for bindgen. |

## The classifier

`wire::classify(buf)` looks at the bytes a client sent first and returns one of:

| Result | When |
|---|---|
| `Tls { sni, alpn }` | A well-formed TLS ClientHello. `sni` is its `host_name`, `alpn` its protocol names in order. |
| `Http { method, version }` | A well-formed HTTP/1.0 or HTTP/1.1 request line. |
| `H2Preface` | The full 24-byte HTTP/2 preface (h2 with prior knowledge). |
| `Need(n)` | Undecided. No verdict is possible before `n` more bytes arrive. |
| `Other` | Anything else, including malformed TLS or HTTP. |

It is a pure function: no state between calls and no I/O, and its work is linear in the input. The caller keeps the bytes and calls again when more arrive. Every undecided state is bounded: at most 16 leading CR/LF bytes, 64 TLS records (about 16.7 KiB on the wire) or an 8 KiB request line, then `Other`.

**Leading CR and LF bytes are skipped before an HTTP/1 request line only**, as RFC 9112 asks of HTTP servers (it requires ignoring at least one empty line). Up to `MAX_LEADING_CRLF` (16) bytes are skipped, and more is `Other`. CR/LF before a ClientHello or the h2 preface is `Other`, because no TLS stack or h2 server accepts those bytes. `wire::crlf_prefix(buf)` gives the count, so the caller can drain them before it hands the connection to the HTTP chain.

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

## Build, test and fuzz

You need Docker. The commands mount `modules/` into the official Rust image.

```bash
docker run --rm -v "$PWD/modules:/src" -w /src rust:1.97.1-bookworm \
  sh -c 'cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked'
```

Fuzzing needs nightly and `cargo-fuzz`. CI pins both (`FUZZ_TOOLCHAIN` and `CARGO_FUZZ_VERSION` in `.github/workflows/modules.yaml`). Pass a scratch corpus directory first, so new inputs don't land in the committed seeds:

```bash
docker run --rm -v "$PWD/modules:/src" -w /src rust:1.97.1-bookworm sh -c '
  rustup toolchain install nightly-2026-11-26 --profile minimal &&
  cargo +nightly-2026-11-26 install cargo-fuzz --locked --version 0.13.2 &&
  mkdir -p /tmp/corpus &&
  cargo +nightly-2026-11-26 fuzz run classify /tmp/corpus fuzz/corpus/classify -- -max_total_time=300 -max_len=24576'
```

A crash leaves its input in `modules/fuzz/artifacts/classify/`. To replay it: `cargo +nightly-2026-11-26 fuzz run classify <file>`.

The fuzz target checks more than "no panic":
- It feeds the input the way a caller would, waiting for each `Need(n)`. The caller must reach the same verdict as a call on the whole input, and never wait past the end of a decided input.
- For inputs up to 1 KiB it classifies every prefix. It finds the first prefix with a verdict, checks that no earlier `Need(n)` reaches past it, and that every later prefix gets the same verdict.
- Longer inputs get the same check at 16 prefixes, against the input's length instead of the exact decision point.

To build the Envoy image:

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
- **Rust fmt, clippy and tests**: `cargo fmt --check`, `cargo clippy -D warnings`, and `cargo test`, on Rust 1.97.1.
- **Fuzz classify**: 3 minutes per PR. A nightly run does 30 minutes.
- **Envoy image with modules**: builds `build/envoy/Dockerfile` for amd64 and arm64, then runs the amd64 image (`envoy --version` and the module directory). The modules compile in `ubuntu:22.04` pinned to the digest Envoy v1.40.2's image is built from. That makes them link against the glibc Envoy runs with (2.35). The image is built, not pushed.
