# Python to Go Migration (`go` branch)

Incremental migration of the OpsDesk VPN Python backend (~100k lines in `opsdesk/`, `app.py`, `bin/opsdesk-remote`, `bin/opsdesk-vpn-helper`) to Go, using the Go standard library wherever practical.

The existing `desktop/` module (`module wintray`) remains its own Go module. The server module lives at the repo root (`github.com/mrzta/opsdesk`).

## Phase 1 — Foundation & First Vertical Slice (done)

- [x] Root Go module (`go.mod`, Go 1.27.5 — latest stable, zero external dependencies)
- [x] `internal/config`: parses `OPSDESK_VPN_*` environment variables and reads `[project].version` from `pyproject.toml`
- [x] `internal/helper`: length-prefixed JSON-over-Unix-socket RPC client matching `opsdesk/helper_rpc.py`
- [x] `internal/core`: operation registry (`Registry`, `Spec`, `OpContext`, `OpError`) and `health.status` matching `opsdesk/core/health.py`
- [x] `internal/server`: HTTP handlers for `GET /api/health`, `GET /api/v1`, `GET/POST /api/v1/ops/{opID}`
- [x] `cmd/opsdesk`: server entrypoint matching `app.py` CLI subcommand names
- [x] `cmd/opsdesk-healthcheck`: certificate-pinned HTTPS healthcheck matching `docker/healthcheck.py`
- [x] Unit tests for `config`, `core`, `helper`, and `server`

## Phase 2 — Auth, State & Read Operations (next)

- [ ] JSON state loader/writer + SQLite access (`history.db`, `logs.db`)
- [ ] Session auth, password hashing, TOTP 2FA, CSRF, and `/api/v1/session`
- [ ] Core read ops: `server.*`, `clients.*`, `dns.*`, `alerts.*`, `activity.*`
- [ ] Reverse-proxy or strangler-fig routing so unmigrated `/api/v1/ops/*` fall through to Python during cutover

## Phase 3 — Write Operations, SSE & Background Jobs

- [ ] Port write operations behind authz + CSRF + action logging
- [ ] SSE live event stream (`/api/v1/stream`)
- [ ] Background CLI jobs matching `app.py`: `collect-history`, `collect-patching`, `backups`, `heal`, `home-look`, `alert-causes`, `morning`, `cves-refresh`
- [ ] TLS serving and `docker/entrypoint.sh` cutover

## Phase 4 — Privileged Helper & Remote Agent

- [ ] Port `opsdesk/helper.py` -> Go binary replacing `bin/opsdesk-vpn-helper`
- [ ] Port `opsdesk-remote` -> single static Go binary (eliminates `python3` requirement on managed Linux hosts)
- [ ] Port `docker/fetch.py` and remaining packaging/build scripts

## Phase 5 — Decommission Python

- [ ] Switch `Dockerfile` to distroless/wolfi binary image (drop `fetch-python.sh`, `requirements.lock`, `uv.lock`, `pyproject.toml`)
- [ ] Remove `opsdesk/`, `app.py`, `gunicorn.conf.py`, `tests/` (once Go parity tests replace them)

## Verify

```sh
go vet ./...
go test ./...
go build ./cmd/...
```
