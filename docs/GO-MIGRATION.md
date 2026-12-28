# Python to Go Migration (`go` branch)

Incremental migration of the OpsDesk VPN Python backend (~100k lines in `opsdesk/`, `app.py`, `bin/opsdesk-remote`, `bin/opsdesk-vpn-helper`) to Go, using the Go standard library wherever practical.

The existing `desktop/` module (`module wintray`) remains its own Go module. The server module lives at the repo root (`github.com/mrzta/opsdesk`, Go 1.27.5).

## Phase 1 — Foundation & First Vertical Slice (done, `b1ee91d`)

- [x] Root Go module (`go.mod`, Go 1.27.5 — latest stable, zero external dependencies)
- [x] `internal/config`: parses `OPSDESK_VPN_*` environment variables and reads `[project].version` from `pyproject.toml`
- [x] `internal/helper`: length-prefixed JSON-over-Unix-socket RPC client matching `opsdesk/helper_rpc.py`
- [x] `internal/core`: operation registry (`Registry`, `Spec`, `OpContext`, `OpError`) and `health.status`
- [x] `internal/server`: HTTP handlers for `GET /api/health`, `GET /api/v1`, `GET/POST /api/v1/ops/{opID}`
- [x] `cmd/opsdesk`: server entrypoint matching `app.py` CLI subcommand names
- [x] `cmd/opsdesk-healthcheck`: certificate-pinned HTTPS healthcheck matching `docker/healthcheck.py`

## Phase 2 — State, Auth Primitives, Server Ops & Strangler Proxy (done, `0d81d08`)

- [x] `internal/jsonstate`: atomic JSON read/write (`WriteJSON`, `ReadJSON`) with damaged-file backup copies (`.damaged-<sha256>`)
- [x] `internal/auth`: `RateLimiter` (exponential backoff), `WaitText`, RFC 6238 TOTP (constant-time compare + replay protection), CSRF helpers
- [x] `internal/core/server.go`: `server.status`, `server.net_status`, `server.cert_status`, `server.dns_status`, `dns.status`
- [x] Strangler-fig reverse proxy fallback in `internal/server` (`OPSDESK_VPN_PYTHON_UPSTREAM`)
- [x] TLS serving (`OPSDESK_VPN_TLS_CERT` / `OPSDESK_VPN_TLS_KEY`), graceful shutdown (`SIGINT`/`SIGTERM`), and `version` subcommand

## Phase 3 — Read Cache, Clients/Alerts/DNS Ops & SSE (in progress)

- [x] `internal/helper/cache.go`: `CachedClient` stale-while-revalidate caching (`READ_TTL = 20s`, `READ_MAX_STALE = 300s`, `Invalidate`)
- [x] `internal/secretbox`: AES-256-GCM encryption at rest (`enc:v1:...`), wire-compatible with `opsdesk/secretbox.py`
- [x] `internal/formatting`: `Plural`, `HumanBytes`, `Ago`, `DurationWords`, `RateUnits`, `AbsTime`
- [x] `internal/connectfrom`: endpoint host extraction and deterministic friendly labels (`Home`, `Office`, `Local network`, `Mobile network`)
- [x] `internal/clientmeta`: `GuessType`, `CleanText`, `ExpiryStatus`, `RoutingLines`
- [x] `internal/dnsbypass`: `ClassifyDNS`, `ByName`
- [x] `internal/invites`: SHA-256-hashed one-time invite `Store`, `State`, `RequestLimiter`
- [x] `internal/brand`: reads product name from `desktop/brand/brand.json`
- [x] `internal/actionlog`: newline-sanitized append-only action logger
- [x] `internal/geo`: compact `OCG1` binary IPv4/IPv6 country lookup (`countries.bin`)
- [x] `internal/core/clients.go`: enriches `clients.list` with `clientmeta`, `connectfrom`, and `dnsbypass`
- [x] `internal/core/rates.go`: `RateTracker` and `RateH` live peer throughput calculation
- [x] `internal/core/clients.go`: `ValidClientName`, `clients.list` (merges `clients.json` metadata)
- [x] `internal/core/alerts.go`: `alerts.get` (redacts `secret`/`token`/`password` with `*_set` flags)
- [x] `internal/core/dns.go`: `dns.server_status`, `dns.zone_status`, `dns.bypass_status`
- [x] `GET /api/v1/stream`: SSE live event endpoint (15 s heartbeat, clean disconnect)
- [ ] SQLite access (`history.db`, `logs.db`) and remaining JSON state stores
- [ ] Argon2id password verification, session cookies, `/api/v1/session`, and CSRF enforcement middleware
- [ ] Remaining core read/write ops (`activity.*`, `backups.*`, `patching.*`, `mounts.*`, `ai.*`, etc.)
- [ ] Background CLI jobs matching `app.py`: `collect-history`, `collect-patching`, `backups`, `heal`, `home-look`, `alert-causes`, `morning`, `cves-refresh`

## Phase 4 — Privileged Helper & Remote Agent (in progress)

- [ ] Port `opsdesk/helper.py` (~21k lines) -> Go binary replacing `bin/opsdesk-vpn-helper`
- [x] `cmd/opsdesk-remote`: static Go replacement skeleton with exact stdin/stdout JSON protocol, SHA-256 self-hash, `/etc/os-release`, `boot_id`, and `hello` op
- [ ] Remaining `opsdesk-remote` ops (`metrics`, `patch-*`, `containers`, `stacks-*`, `pve-*`, `mount-*`, `vpn-*`, etc.)
- [x] `cmd/opsdesk-fetch`: Go replacement for `docker/fetch.py` (scheme checks, no https→http downgrade, 64 MiB cap, SHA-256 pin)
- [ ] Remaining packaging/build scripts

## Phase 5 — Decommission Python

- [ ] Switch `Dockerfile` to a pure Go image (drop `fetch-python.sh`, `requirements.lock`, `uv.lock`, `pyproject.toml`)
- [ ] Remove `opsdesk/`, `app.py`, `gunicorn.conf.py`, `tests/` once Go parity tests cover them

## Build & Verify

```sh
go vet ./...
go test ./...
go build -o build/opsdesk ./cmd/opsdesk
go build -o build/opsdesk-healthcheck ./cmd/opsdesk-healthcheck
go build -o build/opsdesk-remote ./cmd/opsdesk-remote
```
