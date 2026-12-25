# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder

WORKDIR /app

# Cache dependencies before copying full source.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
    && echo "fn main() {}" > src/main.rs \
    && echo "" > src/lib.rs \
    && cargo build --release --locked \
    && rm -rf src

COPY src ./src
RUN touch src/main.rs src/lib.rs \
    && cargo build --release --locked

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 wirewarden \
    && useradd --system --uid 10001 --gid wirewarden --home-dir /data --shell /usr/sbin/nologin wirewarden \
    && mkdir -p /data \
    && chown wirewarden:wirewarden /data

COPY --from=builder /app/target/release/wirewarden /usr/local/bin/wirewarden

USER wirewarden:wirewarden
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080

# Note: Binding to 0.0.0.0 enables mandatory token auth (set WIREWARDEN_AUTH_TOKEN
# or check container logs for the auto-generated token). Publish on loopback
# (`-p 127.0.0.1:8080:8080`) or place behind an HTTPS reverse proxy.
ENTRYPOINT ["wirewarden"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8080", "--db", "/data/wirewarden.db"]
