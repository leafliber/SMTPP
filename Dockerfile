# syntax=docker/dockerfile:1
# =============================================================================
# Stage 1: Native Multi-Arch Rust Cross-Compiler (linux/arm64 & linux/amd64)
# =============================================================================
FROM --platform=$BUILDPLATFORM rust:1-slim-bookworm AS builder

ARG BUILDARCH
ARG TARGETARCH

WORKDIR /build

# Install native or cross toolchain + OpenSSL headers for the target architecture
RUN set -eux; \
    if [ "$TARGETARCH" = "$BUILDARCH" ]; then \
        apt-get update; \
        apt-get install -y --no-install-recommends pkg-config gcc libc6-dev libssl-dev ca-certificates; \
    elif [ "$TARGETARCH" = "amd64" ]; then \
        dpkg --add-architecture amd64; \
        apt-get update; \
        apt-get install -y --no-install-recommends pkg-config gcc-x86-64-linux-gnu libc6-dev-amd64-cross libssl-dev:amd64 ca-certificates; \
        rustup target add x86_64-unknown-linux-gnu; \
    elif [ "$TARGETARCH" = "arm64" ]; then \
        dpkg --add-architecture arm64; \
        apt-get update; \
        apt-get install -y --no-install-recommends pkg-config gcc-aarch64-linux-gnu libc6-dev-arm64-cross libssl-dev:arm64 ca-certificates; \
        rustup target add aarch64-unknown-linux-gnu; \
    else \
        echo "Unsupported TARGETARCH: $TARGETARCH" >&2; exit 1; \
    fi; \
    rm -rf /var/lib/apt/lists/*

# Cache crate dependencies before copying application source
COPY smtpp-server/Cargo.toml ./Cargo.toml
RUN mkdir -p src && echo "fn main() {}" > src/main.rs && \
    if [ "$TARGETARCH" = "amd64" ]; then \
        RUST_TARGET="x86_64-unknown-linux-gnu"; \
        if [ "$BUILDARCH" != "amd64" ]; then \
            export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc; \
            export CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc; \
            export PKG_CONFIG_ALLOW_CROSS=1; \
            export PKG_CONFIG_LIBDIR=/usr/lib/x86_64-linux-gnu/pkgconfig; \
        fi; \
        cargo build --release --target "$RUST_TARGET"; \
    else \
        RUST_TARGET="aarch64-unknown-linux-gnu"; \
        if [ "$BUILDARCH" != "arm64" ]; then \
            export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc; \
            export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc; \
            export PKG_CONFIG_ALLOW_CROSS=1; \
            export PKG_CONFIG_LIBDIR=/usr/lib/aarch64-linux-gnu/pkgconfig; \
        fi; \
        cargo build --release --target "$RUST_TARGET"; \
    fi && \
    rm -rf src

# Build actual smtpp-server release binary
COPY smtpp-server/compat ./compat
COPY smtpp-server/build.rs ./build.rs
COPY smtpp-server/src ./src
RUN set -eux; \
    touch src/main.rs; \
    if [ "$TARGETARCH" = "amd64" ]; then \
        RUST_TARGET="x86_64-unknown-linux-gnu"; \
        if [ "$BUILDARCH" != "amd64" ]; then \
            export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc; \
            export CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc; \
            export PKG_CONFIG_ALLOW_CROSS=1; \
            export PKG_CONFIG_LIBDIR=/usr/lib/x86_64-linux-gnu/pkgconfig; \
        fi; \
    else \
        RUST_TARGET="aarch64-unknown-linux-gnu"; \
        if [ "$BUILDARCH" != "arm64" ]; then \
            export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc; \
            export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc; \
            export PKG_CONFIG_ALLOW_CROSS=1; \
            export PKG_CONFIG_LIBDIR=/usr/lib/aarch64-linux-gnu/pkgconfig; \
        fi; \
    fi; \
    cargo build --release --target "$RUST_TARGET"; \
    cp "target/${RUST_TARGET}/release/smtpp-server" /usr/local/bin/smtpp-server

# =============================================================================
# Stage 2: Minimal Hardened Runtime Image
# =============================================================================
FROM debian:bookworm-slim AS runtime

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates libssl3 tzdata && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --system --uid 10001 --create-home --home-dir /var/lib/smtpp smtpp && \
    mkdir -p /etc/smtpp/certs /var/lib/smtpp/data && \
    chown -R smtpp:smtpp /var/lib/smtpp /etc/smtpp

COPY --from=builder /usr/local/bin/smtpp-server /usr/local/bin/smtpp-server
COPY config/server.template.toml /etc/smtpp/server.toml

WORKDIR /var/lib/smtpp
USER smtpp

ENV RUST_LOG=info,smtpp_server=info
EXPOSE 36001 36080

ENTRYPOINT ["/usr/local/bin/smtpp-server"]
CMD ["--config", "/etc/smtpp/server.toml", "--sync-on-start"]
