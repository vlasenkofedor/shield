# syntax=docker/dockerfile:1

# Stage 1: Build static release binary (0 external Rust crates)
FROM rust:1.85-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY assets ./assets
RUN cargo build --release -p shield-cli

# Stage 2: Minimal non-root runtime image
FROM debian:bookworm-slim AS runtime
RUN useradd --system --uid 10001 --create-home shield && \
    mkdir -p /var/lib/shield/data /var/lib/shield/watch_in && \
    chown -R shield:shield /var/lib/shield

COPY --from=builder /build/target/release/shield-cli /usr/local/bin/shield-cli

USER shield
WORKDIR /var/lib/shield
EXPOSE 8787

ENTRYPOINT ["/usr/local/bin/shield-cli"]
CMD ["hub", "--bind", "0.0.0.0:8787", "/var/lib/shield/data"]
