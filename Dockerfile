# syntax=docker/dockerfile:1

# Stage 1: Build release binary and embedded CO-RE eBPF object
FROM rust:1.101.0-bookworm AS builder
RUN apt-get update && apt-get install --no-install-recommends -y clang libbpf-dev && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
COPY assets ./assets
RUN cargo build --release --locked -p shield-cli

# Stage 2: Minimal non-root runtime image
FROM debian:bookworm-slim AS runtime
RUN groupadd --system --gid 10001 shield && \
    useradd --system --uid 10001 --gid shield --create-home shield && \
    mkdir -p /var/lib/shield/data /var/lib/shield/watch_in && \
    chown -R shield:shield /var/lib/shield

COPY --from=builder /build/target/release/shield-cli /usr/local/bin/shield-cli

USER shield
WORKDIR /var/lib/shield
EXPOSE 8787

ENTRYPOINT ["/usr/local/bin/shield-cli"]
# Bind loopback by default; place behind a TLS-terminating reverse proxy and pass --bind 0.0.0.0:8787 --tls-terminated when exposing
CMD ["hub", "--bind", "127.0.0.1:8787", "/var/lib/shield/data"]
