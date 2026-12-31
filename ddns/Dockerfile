# cloudflare-ddns: one program and the list of certificate authorities, and nothing else. Build it from the top of the repository:
#   docker build -f ddns/Dockerfile -t cloudflare-ddns .
FROM --platform=$BUILDPLATFORM golang:1 AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd/cloudflare-ddns cmd/cloudflare-ddns
COPY internal/ddns internal/ddns
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
# It needs nothing but Go's own library, so nothing is downloaded: GOPROXY=off proves it.
RUN CGO_ENABLED=0 GOPROXY=off GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=$VERSION" \
      -o /out/cloudflare-ddns ./cmd/cloudflare-ddns

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/cloudflare-ddns /cloudflare-ddns
LABEL org.opencontainers.image.title="cloudflare-ddns" \
      org.opencontainers.image.description="Keeps a name at Cloudflare pointing at a machine whose address changes" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.source="https://github.com/mrzta/opsdesk-vpn"
USER 65532:65532
ENTRYPOINT ["/cloudflare-ddns"]
