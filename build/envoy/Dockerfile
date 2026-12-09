# Envoy plus the gateway's dynamic modules, built from modules/.
FROM rust:1.97.1-bookworm@sha256:0e2bcaef56d041a486784e54104a81aebe0da44bd03019bd70bc0401e42e4a97 AS rust

# The base of envoyproxy/envoy:v1.40.2, so modules link against the glibc Envoy runs with.
FROM ubuntu:22.04@sha256:5ec03bb3441e8b0bf3b4f9cd4629a1ae763010dc3035bb8da3ae6cf026486401 AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates gcc libc6-dev clang libclang-dev \
    && rm -rf /var/lib/apt/lists/*
COPY --from=rust /usr/local/cargo /usr/local/cargo
COPY --from=rust /usr/local/rustup /usr/local/rustup
ENV CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup RUSTUP_TOOLCHAIN=1.97.1 \
    PATH=/usr/local/cargo/bin:$PATH CARGO_TARGET_DIR=/target

# Test images pass filters/panic-trigger; the shipped image builds with none.
ARG MODULE_FEATURES=""
RUN --mount=type=bind,source=modules,target=/work \
    --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    cd /work \
    && cargo build --release --locked --workspace --features "$MODULE_FEATURES" \
    && mkdir /out \
    && find /target/release -maxdepth 1 -name 'lib*.so' -exec cp {} /out/ \;

# envoy-netns-launch: static, so it runs on Envoy's base whatever glibc it has.
FROM --platform=$BUILDPLATFORM golang:1.27.4-trixie AS launcher
ARG TARGETOS TARGETARCH
WORKDIR /work
RUN --mount=type=bind,source=go.mod,target=go.mod \
    --mount=type=bind,source=go.sum,target=go.sum \
    --mount=type=bind,source=cmd/envoy-netns-launch,target=cmd/envoy-netns-launch \
    --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/envoy-netns-launch ./cmd/envoy-netns-launch

FROM envoyproxy/envoy:v1.40.2@sha256:8de97e654644827d62afdbf7e1d3dc9fee01a8690d410dd1c63a30dc6b6cecbb

ENV ENVOY_DYNAMIC_MODULES_SEARCH_PATH=/usr/local/lib/envoy/modules
COPY --from=builder /out/ /usr/local/lib/envoy/modules/

# envoy-netns-launch holds CAP_SYS_ADMIN permitted only (no effective bit, so it execs in any
# container). With SANDBOX_GATEWAY_NETNS_UPSTREAM=true, run-envoy.sh's last step has it raise
# SYS_ADMIN to ambient and exec /usr/local/bin/envoy, the only program it runs, for upstream
# connections in a pod's network namespace (-netns-upstream) as a non-root user. envoy must
# exist and have no file capabilities.
RUN --mount=type=bind,from=launcher,source=/out/envoy-netns-launch,target=/tmp/envoy-netns-launch \
    install -m 0755 /tmp/envoy-netns-launch /usr/local/bin/envoy-netns-launch \
    && apt-get update \
    && apt-get install -y --no-install-recommends libcap2-bin \
    && setcap cap_sys_admin=p /usr/local/bin/envoy-netns-launch \
    && getcap /usr/local/bin/envoy-netns-launch | grep -q 'cap_sys_admin=p$' \
    && test -f /usr/local/bin/envoy && test ! -L /usr/local/bin/envoy \
    && envoycaps="$(getcap /usr/local/bin/envoy 2>&1)" && test -z "$envoycaps" \
    && apt-get purge -y libcap2-bin \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*
