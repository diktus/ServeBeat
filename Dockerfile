# Stage 1: Build
FROM rust:1-slim-bookworm AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY migrations ./migrations
COPY src ./src

RUN cargo build --release

# Stage 2: Minimal runtime
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -m servebeat

WORKDIR /data
RUN chown servebeat:servebeat /data
COPY --from=builder /app/target/release/servebeat /usr/local/bin/servebeat

ENV HOST=0.0.0.0
ENV PORT=3001
ENV DATABASE_URL="sqlite:/data/servebeat.db?mode=rwc"

EXPOSE 3001
USER servebeat

ENTRYPOINT ["servebeat"]
