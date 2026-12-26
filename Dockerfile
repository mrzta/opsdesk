# OpsDesk VPN in a container: WireGuard, DNS and the web interface (see compose.yaml and
# compose.host.yaml).
# Bundled CPython, ACME client and hash-pinned dependencies.
# Build stage only (nothing from it ships): Chainguard's Node, rebuilt daily, no login needed.
FROM cgr.dev/chainguard/node:latest-dev AS ui
USER root
WORKDIR /src/frontend
COPY frontend/ ./
# The product's name, for the screens.
COPY desktop/brand/brand.json /src/desktop/brand/brand.json
RUN sh build.sh

# The web server for sites the user puts online; it only runs while public access is on. Built here so it has
# the newest Go and libraries. CI passes the date: at most one build a day.
FROM cgr.dev/chainguard/go:latest-dev AS caddy
USER root
COPY packaging/build-caddy.sh /tmp/
ARG CADDY_REFRESH=0
RUN echo "caddy refresh $CADDY_REFRESH" && sh /tmp/build-caddy.sh /caddy

FROM debian:trixie-slim AS build
RUN apt-get update -q && apt-get install -y -q --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY packaging/fetch-python.sh packaging/fetch-python.sh
COPY packaging/python.pin packaging/python.pin
RUN sh packaging/fetch-python.sh /usr/lib/opsdesk-vpn/python
COPY packaging/fetch-lego.sh packaging/
# A new value (CI passes the build time) re-runs the download, so lego is always the latest release.
ARG LEGO_REFRESH=0
RUN echo "lego refresh $LEGO_REFRESH" && sh packaging/fetch-lego.sh /usr/lib/opsdesk-vpn/lego
# pip is only needed to build the venv. Removing it (and ensurepip) from the runtime keeps a package
# manager out of the image and drops pip's vendored pkg_resources/SBOM metadata for setuptools 70.3.0.
COPY requirements.lock .
RUN /usr/lib/opsdesk-vpn/python/bin/python3 -m venv /usr/lib/opsdesk-vpn/venv \
 && /usr/lib/opsdesk-vpn/venv/bin/pip install --quiet --no-input --require-hashes -r requirements.lock \
 && rm -rf /usr/lib/opsdesk-vpn/venv/bin/pip* \
      /usr/lib/opsdesk-vpn/venv/lib/python3.*/site-packages/pip* \
      /usr/lib/opsdesk-vpn/python/lib/python3.*/site-packages/pip* \
      /usr/lib/opsdesk-vpn/python/lib/python3.*/ensurepip \
      /usr/lib/opsdesk-vpn/venv/lib/python3.*/site-packages/setuptools* \
      /usr/lib/opsdesk-vpn/python/lib/python3.*/site-packages/setuptools*

FROM build AS wgquick
# Wolfi's wireguard-tools has no wg-quick: take that one bash script from Debian's package. And the list of
# hardware makers, so the home map can say who made a device.
COPY packaging/make-vendors.py /tmp/
COPY packaging/make-countries.py /tmp/
RUN apt-get update -q && cd /tmp && apt-get download -q wireguard-tools ieee-data \
 && dpkg-deb -x wireguard-tools_*.deb /wg && test -x /wg/usr/bin/wg-quick \
 && dpkg-deb -x ieee-data_*.deb /ieee \
 && /usr/lib/opsdesk-vpn/python/bin/python3 make-vendors.py /ieee/usr/share/ieee-data/oui.txt /vendors.txt \
 && /usr/lib/opsdesk-vpn/python/bin/python3 make-countries.py /countries.bin

FROM cgr.dev/chainguard/wolfi-base:latest
LABEL org.opencontainers.image.title="OpsDesk VPN" \
      org.opencontainers.image.description="Web UI that runs a WireGuard server"
# Tools the root helper calls (wg-quick, iptables, qrencode for client QR codes, openssl for the self-signed
# certificate), dnsmasq: DNS for VPN clients (ad blocking, internal names) runs in this container, and
# conntrack: a device that changes its exit node starts its connections again at once (1.2 MB with its libraries).
# tzdata: update windows and planned restarts follow the clock changes of each server's own time zone.
# Wolfi: a small glibc base rebuilt daily with fixes, so far fewer packages and open CVEs than a general
# distribution. No curl or dig (the health check and the backup download are Python), and no package
# manager left in the image: a compromised process cannot install tools.
RUN apk add --no-cache wireguard-tools iptables iproute2 conntrack-tools dnsmasq openssl qrencode procps bash coreutils setpriv \
      openssh-client openssh-keygen openssh-keyscan smartmontools tzdata \
 && addgroup -S -g 10001 opsdesk-vpn \
 && adduser -S -D -H -u 10001 -G opsdesk-vpn -h /nonexistent -s /sbin/nologin opsdesk-vpn \
 && addgroup -S -g 10002 opsdesk-online \
 && adduser -S -D -H -u 10002 -G opsdesk-online -h /nonexistent -s /sbin/nologin opsdesk-online \
 && rm -f /usr/bin/apk /sbin/apk
COPY --from=wgquick /wg/usr/bin/wg-quick /usr/bin/wg-quick
COPY --from=wgquick /vendors.txt /usr/lib/opsdesk-vpn/vendors.txt
COPY --from=wgquick /countries.bin /usr/lib/opsdesk-vpn/countries.bin
COPY --from=build /usr/lib/opsdesk-vpn/python /usr/lib/opsdesk-vpn/python
COPY --from=build /usr/lib/opsdesk-vpn/venv /usr/lib/opsdesk-vpn/venv
WORKDIR /usr/lib/opsdesk-vpn
ARG VERSION=""
# The base is always the latest (never pinned); CI records which digest it resolved to, so an image can
# be traced and rebuilt against the same base.
ARG BASE_DIGEST=""
# Where the releases of the Windows app are: https://server/owner/name. Without it PCs are not offered new versions.
ARG APP_FEED=""
# OpsDesk reads the version label of the newest image on Docker Hub to tell its owner about an update.
LABEL org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.base.name="cgr.dev/chainguard/wolfi-base:latest" \
      org.opencontainers.image.base.digest="$BASE_DIGEST"
COPY app.py gunicorn.conf.py pyproject.toml LICENSE ./
# The app reports pyproject's version; CI passes the release's (VERSION=3.0.26).
# (busybox sed has no "0,/re/" address: it silently changed nothing, so every image said 3.1.0.)
RUN if [ -n "$VERSION" ]; then \
      sed -i "/^\[project\]/,/^version = /s/^version = .*/version = \"$VERSION\"/" pyproject.toml \
      && grep -qx "version = \"$VERSION\"" pyproject.toml; \
    fi
COPY opsdesk opsdesk
COPY desktop/brand/brand.json desktop/brand/brand.json
COPY bin bin
COPY opsdesk-vpn-passwd /usr/local/bin/opsdesk-vpn-passwd
COPY --from=build /usr/lib/opsdesk-vpn/lego bin/lego
COPY --from=caddy /caddy bin/caddy
COPY static static
COPY --from=ui /src/static/app static/app
COPY templates templates
COPY docker/entrypoint.sh /usr/local/bin/opsdesk-entrypoint
COPY docker/jobs.sh /usr/local/bin/opsdesk-jobs
COPY docker/online.sh /usr/local/bin/opsdesk-online
COPY docker/systemctl /usr/bin/systemctl
COPY docker/as-web /usr/local/bin/opsdesk-as-web
COPY docker/first-device /usr/local/bin/opsdesk-first-device
COPY docker/healthcheck.py /usr/local/lib/opsdesk-healthcheck.py
COPY docker/fetch.py /usr/local/lib/opsdesk-fetch.py
COPY docker/iptables-auto /usr/local/lib/opsdesk-iptables-auto
# Compiled here once: the background jobs start Python several times a minute, and the image is read-only.
RUN chmod 0755 /usr/bin/systemctl /usr/local/bin/opsdesk-as-web /usr/local/bin/opsdesk-first-device /usr/local/bin/opsdesk-entrypoint /usr/local/bin/opsdesk-jobs /usr/local/bin/opsdesk-online /usr/local/bin/opsdesk-vpn-passwd bin/* \
 && chmod 0755 /usr/local/lib/opsdesk-iptables-auto \
 && for n in iptables iptables-save iptables-restore ip6tables ip6tables-save ip6tables-restore; do \
      ln -sf /usr/local/lib/opsdesk-iptables-auto /usr/bin/$n; done \
 && /usr/lib/opsdesk-vpn/venv/bin/python -m compileall -q --invalidation-mode unchecked-hash opsdesk \
 && python_ver=$(/usr/lib/opsdesk-vpn/venv/bin/python -c 'import sys; print(sys.version.split()[0])') \
 && echo "built with Python $python_ver"
ENV OPSDESK_VPN_STATE=/var/lib/opsdesk-vpn \
    OPSDESK_VPN_APP_FEED="$APP_FEED" \
    OPSDESK_VPN_KEY_FILE=/var/lib/opsdesk-vpn/master.key \
    OPSDESK_VPN_LOG=/var/log/opsdesk-vpn/actions.log \
    OPSDESK_VPN_PORT=8090 \
    OPSDESK_VPN_DNS_PROCESS=1 \
    OPSDESK_VPN_CONTAINER=1 \
    PYTHONDONTWRITEBYTECODE=1
VOLUME ["/var/lib/opsdesk-vpn", "/var/log/opsdesk-vpn"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --start-interval=2s \
  CMD ["/usr/lib/opsdesk-vpn/venv/bin/python", "-I", "/usr/local/lib/opsdesk-healthcheck.py"]
ENTRYPOINT ["/usr/local/bin/opsdesk-entrypoint"]
