# OpsDesk VPN in a container: WireGuard, DNS and the web interface (see compose.yaml and compose.host.yaml).
# The bases are always the newest, never pinned: they are rebuilt daily with fixes.

# The screens. Chainguard's Node needs no login.
FROM cgr.dev/chainguard/node:latest-dev AS ui
USER root
WORKDIR /src/frontend
COPY frontend/ ./
RUN sh build.sh

# The program, and all that goes with it, in /out.
FROM golang:1 AS build
WORKDIR /src
# Wolfi's wireguard-tools has no wg-quick: take that one bash script from Debian's package.
RUN apt-get update -q && apt-get download -q wireguard-tools \
 && dpkg-deb -x wireguard-tools_*.deb /wg && install -D /wg/usr/bin/wg-quick /out/usr/bin/wg-quick
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
COPY .github/version ./
ARG VERSION=""
RUN CGO_ENABLED=0 go build -trimpath -tags timetzdata -ldflags "-s -w -X main.buildVersion=${VERSION:-$(cat version)}" \
      -o /out/usr/bin/opsdesk ./cmd/opsdesk
WORKDIR /out/usr/lib/opsdesk-vpn
COPY LICENSE NOTICE.md ./
# What the installer puts on a server, so that it always fits this very image.
COPY compose.yaml compose.host.yaml compose.domain.yaml compose.secrets.yaml compose.ddns.yaml docker/env.example install/
COPY static static
COPY --from=ui /src/static/app static/app

FROM cgr.dev/chainguard/wolfi-base:latest
# What the root helper calls: wg-quick (bash), iptables, dnsmasq (DNS for the devices, with ad blocking),
# qrencode (a device's QR code) and conntrack: a device that changes its exit node starts its connections again at once.
# "iptables" is the variant that this server uses: "opsdesk start" makes that link. opsdesk-vpn-passwd is what people
# type to reset the password. No package manager stays: a process that is broken into cannot install tools.
RUN apk add --no-cache wireguard-tools bash iptables iproute2 conntrack-tools dnsmasq qrencode setpriv \
 && for n in iptables iptables-save iptables-restore ip6tables ip6tables-save ip6tables-restore; do ln -sf /run/xtables /usr/bin/$n; done \
 && ln -s opsdesk /usr/bin/opsdesk-vpn-passwd \
 && addgroup -S -g 10001 opsdesk-vpn \
 && adduser -S -D -H -u 10001 -G opsdesk-vpn -h /nonexistent -s /sbin/nologin opsdesk-vpn \
 && rm -rf /usr/bin/apk /sbin/apk /usr/share/doc
COPY --from=build /out /
WORKDIR /usr/lib/opsdesk-vpn
# Where the releases of the Windows app are: https://server/owner/name. Without it PCs are not offered new versions.
ARG APP_FEED=""
ENV OPSDESK_VPN_APP_FEED="$APP_FEED"
ARG VERSION=""
# Which base "latest" was, so that an image can be traced and built again.
ARG BASE_DIGEST=""
# OpsDesk reads the version label of the newest image to tell its owner about an update.
LABEL org.opencontainers.image.title="OpsDesk VPN" \
      org.opencontainers.image.description="Web UI that runs a WireGuard server" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.source="https://github.com/mrzta/opsdesk-vpn" \
      org.opencontainers.image.base.name="cgr.dev/chainguard/wolfi-base:latest" \
      org.opencontainers.image.base.digest="$BASE_DIGEST"
VOLUME ["/var/lib/opsdesk-vpn", "/var/log/opsdesk-vpn"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --start-interval=2s CMD ["opsdesk", "health"]
ENTRYPOINT ["opsdesk", "start"]
