# Python to Go Migration (`go` branch)

Incremental migration of the OpsDesk VPN **4.0.1** Python backend (rebased onto `origin/main` `016f858`, where `OpsDesk is only the VPN` cut the Python footprint by ~80%) to Go **1.27.5**, using the Go standard library wherever practical.

Remaining Python footprint in 4.0.1:
- `opsdesk/`: 83 files (~20,942 lines; `opsdesk/helper.py` is 6,666 lines)
- `app.py`: 43 lines (`set-password` and `collect-history` CLI jobs only)
- `docker/`: `healthcheck.py` and `fetch.py` (100 lines total — both ported to Go)

The existing `desktop/` module (`module wintray`) remains its own Go module. The server module lives at the repo root (`github.com/mrzta/opsdesk`, Go 1.27.5).

## Completed (all zero external deps, stdlib only)

### Binaries (`cmd/`)
- [x] `cmd/opsdesk`: HTTP/TLS server, graceful shutdown, `version` subcommand, strangler-fig proxy fallback (`OPSDESK_VPN_PYTHON_UPSTREAM`), CLI stub names matching 4.0.1 (`set-password`, `collect-history`)
- [x] `cmd/opsdesk-healthcheck`: certificate-pinned HTTPS healthcheck matching `docker/healthcheck.py`
- [x] `cmd/opsdesk-fetch`: backup downloader matching `docker/fetch.py` (scheme checks, no https→http downgrade, 64 MiB cap, SHA-256 pin)

### Core & Support Packages (`internal/`)
- [x] `internal/config`: `OPSDESK_VPN_*` env parsing + `[project].version` reader
- [x] `internal/helper`: Unix-socket length-prefixed JSON RPC client (`opsdesk/helper_rpc.py`) + `CachedClient` stale-while-revalidate cache (`READ_TTL = 20s`, `READ_MAX_STALE = 300s`)
- [x] `internal/jsonstate`: atomic JSON read/write with `.damaged-<sha256>` backup preservation
- [x] `internal/secretbox`: AES-256-GCM encryption at rest (`enc:v1:...`), byte-for-byte compatible with `opsdesk/secretbox.py`
- [x] `internal/auth`: `RateLimiter` (exponential backoff), `WaitText`, RFC 6238 TOTP (constant-time compare + replay protection), CSRF helpers
- [x] `internal/actionlog`: newline-sanitized append-only action logger
- [x] `internal/brand`: reads `desktop/brand/brand.json`
- [x] `internal/formatting`: `Plural`, `HumanBytes`, `Ago`, `DurationWords`, `RateUnits`, `AbsTime`
- [x] `internal/connectfrom`: endpoint host parsing and deterministic friendly labels
- [x] `internal/clientmeta`: `GuessType`, `CleanText`, `ExpiryStatus`, `RoutingLines`
- [x] `internal/dnsbypass`: `ClassifyDNS`, `ByName`
- [x] `internal/invites`: SHA-256-hashed one-time invite `Store`, `State`, `RequestLimiter`
- [x] `internal/core`: operation `Registry`, `RateTracker`/`RateH`, and 10 native operations:
  - `health.status`
  - `server.status`, `server.net_status`, `server.cert_status`, `server.dns_status`
  - `clients.list` (enriched with `clientmeta`, `connectfrom`, `dnsbypass`)
  - `dns.status`, `dns.server_status`, `dns.zone_status`, `dns.bypass_status`
- [x] `internal/server`: `GET /api/health`, `GET /api/v1`, `GET/POST /api/v1/ops/{opID}`, `GET /api/v1/stream` (SSE heartbeat), and strangler-fig proxy fallback

*(Removed in alignment with 4.0.1 `main`: `cmd/opsdesk-remote`, `internal/geo`, and `internal/core/alerts.go`.)*

## Remaining Work

### Auth, State & Remaining Core Ops (`opsdesk/core/` — 28 files total)
- [ ] SQLite access (`history.db`, `logs.db`) and `collect-history` / `set-password` CLI jobs
- [ ] Argon2id password verification, session cookies, `/api/v1/session`, CSRF middleware
- [ ] Remaining core read/write ops (`app_status`, `backups`, `client_log`, `domains`, `invites`, `links`, `logs`, `network_view`, `passkeys`, `pc_vpn`, `sealing`, `security`, `spool`, `stores`, `updates`, `vpn_providers`, `web_interface`)

### Privileged Helper & Cutover
- [ ] Port `opsdesk/helper.py` (6,666 lines) → Go binary replacing `bin/opsdesk-vpn-helper`
- [ ] Switch `Dockerfile` to pure Go image and remove Python (`opsdesk/`, `app.py`, `gunicorn.conf.py`, `requirements.lock`, `uv.lock`)

## Build & Verify

```sh
go vet ./...
go test -count=1 ./...
go build -o build/opsdesk ./cmd/opsdesk
go build -o build/opsdesk-healthcheck ./cmd/opsdesk-healthcheck
go build -o build/opsdesk-fetch ./cmd/opsdesk-fetch
```
