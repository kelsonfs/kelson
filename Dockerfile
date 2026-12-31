# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        clang \
        cmake \
        libclang-dev \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# Copy workspace manifests, crate sources (including embedded UI assets), and embedded SKILL.md.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY skills ./skills

ARG TARGETARCH

RUN --mount=type=cache,id=kelson-cargo-registry-${TARGETARCH},sharing=locked,target=/usr/local/cargo/registry \
    --mount=type=cache,id=kelson-cargo-git-${TARGETARCH},sharing=locked,target=/usr/local/cargo/git \
    --mount=type=cache,id=kelson-target-${TARGETARCH},sharing=locked,target=/src/target \
    cargo build --release --locked \
        -p kelson-server --bin kelson \
        -p kelson-ublkd --bin kelson-ublkd \
        -p kelson-guest-agent --bin kelson-guest-agent \
    && cp target/release/kelson target/release/kelson-ublkd target/release/kelson-guest-agent /tmp/

FROM ubuntu:24.04

LABEL org.opencontainers.image.title="Kelson" \
      org.opencontainers.image.description="Versioned workspaces and on-demand microVM compute for AI agents" \
      org.opencontainers.image.source="https://github.com/kelsonfs/kelson" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        e2fsprogs \
        git \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 kelson \
    && useradd --system --uid 10001 --gid kelson \
        --home-dir /var/lib/kelson --create-home \
        --shell /usr/sbin/nologin kelson

COPY --from=builder /tmp/kelson /tmp/kelson-ublkd /tmp/kelson-guest-agent /usr/local/bin/
COPY LICENSE-MIT LICENSE-APACHE /usr/share/doc/kelson/

USER kelson
WORKDIR /var/lib/kelson
VOLUME ["/var/lib/kelson"]

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/health >/dev/null || exit 1

# Non-loopback binds refuse to start unless KELSON_API_KEY is set
# (or --allow-insecure-no-auth is explicitly passed for isolated local testing).
ENTRYPOINT ["kelson"]
CMD ["--data-dir", "/var/lib/kelson", "serve", "--addr", "0.0.0.0:8080"]
