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

# The netns shim (LD_PRELOAD), against the same glibc.
RUN --mount=type=bind,source=build/envoy/netns-shim,target=/shim \
    mkdir /shim-out \
    && gcc -shared -fPIC -O2 -Wall -Wextra -Werror -o /shim-out/libnetns_shim.so /shim/netns_shim.c -ldl -lpthread \
    && gcc -O2 -Wall -Wextra -Werror -o /shim-out/netns-connector-check /shim/netns_check.c -ldl

FROM envoyproxy/envoy:v1.40.2@sha256:8de97e654644827d62afdbf7e1d3dc9fee01a8690d410dd1c63a30dc6b6cecbb

ENV ENVOY_DYNAMIC_MODULES_SEARCH_PATH=/usr/local/lib/envoy/modules
COPY --from=builder /out/ /usr/local/lib/envoy/modules/
COPY --from=builder /shim-out/libnetns_shim.so /usr/local/lib/sandbox-gateway/libnetns_shim.so
COPY --from=builder /shim-out/netns-connector-check /usr/local/bin/netns-connector-check

# Envoy runs with no capability; the netns shim gets its upstream sockets from node-agent's connector.
RUN test -f /usr/local/bin/envoy && test ! -L /usr/local/bin/envoy \
    && apt-get update \
    && apt-get install -y --no-install-recommends libcap2-bin \
    && envoycaps="$(getcap /usr/local/bin/envoy 2>&1)" && test -z "$envoycaps" \
    && apt-get purge -y libcap2-bin \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*
