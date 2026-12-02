# --- webtunnel client (not packaged in Debian; gitlab.torproject.org is often
# --- unreachable, so build via the Go module proxy) ---
FROM golang:bookworm AS webtunnel
ARG WEBTUNNEL_VERSION=v0.0.7
RUN GOPROXY=https://proxy.golang.org GOBIN=/out \
    go install gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/webtunnel/main/client@${WEBTUNNEL_VERSION} \
 && mv /out/client /out/webtunnel-client

FROM debian:stable-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      tor obfs4proxy \
      python3 python3-aiohttp python3-stem \
      ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

COPY --from=webtunnel /out/webtunnel-client /usr/bin/webtunnel-client

RUN useradd -r -u 10001 -m torproxy \
 && mkdir -p /data \
 && chown -R torproxy:torproxy /data

COPY controller/ /opt/controller/
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENV DATA_DIR=/data \
    SOCKS_PORT=9050 \
    PANEL_PORT=8080 \
    CONTROL_PORT=9051 \
    TOR_BIN=/usr/bin/tor \
    OBFS4_BIN=/usr/bin/obfs4proxy \
    WEBTUNNEL_BIN=/usr/bin/webtunnel-client

USER torproxy
VOLUME /data
EXPOSE 9050 8080

HEALTHCHECK --interval=60s --timeout=30s --start-period=180s \
  CMD curl -fsS http://127.0.0.1:8080/api/status | grep -qE '"status": "(OK|DEGRADED|RECOVERING|STARTING)"' || exit 1

ENTRYPOINT ["/entrypoint.sh"]
