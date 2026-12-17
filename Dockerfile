# xBGPMon -- multi-stage build: Rust binary + static UI
FROM rust:1.85-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --bin xbgpmon

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /src/target/release/xbgpmon /usr/local/bin/xbgpmon
COPY ui /app/ui
COPY xbgpmon.toml.example /app/xbgpmon.toml.example
RUN mkdir -p /app/data
VOLUME ["/app/data"]
ENV XBGPMON_DATABASE=/app/data/xbgpmon.db \
    XBGPMON_BIND=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["xbgpmon", "--config", "/app/xbgpmon.toml"]
