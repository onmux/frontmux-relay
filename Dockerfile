# Project: https://github.com/onmux/frontmux-relay
# Multi-stage Docker build: compiles static musl binary, then runs on tiny Alpine (~12 MB total)

FROM rust:1.83-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /build
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
RUN cargo build --release

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
WORKDIR /data
COPY --from=builder /build/target/release/frontmux-relay /usr/local/bin/frontmux-relay
COPY config.example.json /app/config.example.json

EXPOSE 8085 8086
ENTRYPOINT ["/usr/local/bin/frontmux-relay"]
CMD ["-c", "/data/config.json", "--host", "0.0.0.0", "--no-prompt"]
