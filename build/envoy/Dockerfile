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

FROM envoyproxy/envoy:v1.40.2@sha256:8de97e654644827d62afdbf7e1d3dc9fee01a8690d410dd1c63a30dc6b6cecbb

ENV ENVOY_DYNAMIC_MODULES_SEARCH_PATH=/usr/local/lib/envoy/modules
COPY --from=builder /out/ /usr/local/lib/envoy/modules/

# envoy-netns: a copy of envoy with CAP_SYS_ADMIN as a file capability, so Envoy running as a
# non-root user can open upstream connections in a pod's network namespace (-netns-upstream).
# run-envoy.sh runs it only with SANDBOX_GATEWAY_NETNS_UPSTREAM=true. The kernel refuses to exec
# it in a container that does not add SYS_ADMIN, so envoy itself stays without capabilities.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libcap2-bin \
    && cp /usr/local/bin/envoy /usr/local/bin/envoy-netns \
    && setcap cap_sys_admin=ep /usr/local/bin/envoy-netns \
    && getcap /usr/local/bin/envoy-netns | grep -q cap_sys_admin=ep \
    && test -z "$(getcap /usr/local/bin/envoy)" \
    && apt-get purge -y libcap2-bin \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*
