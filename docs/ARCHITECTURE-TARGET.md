# OpsDesk VPN: target architecture (what is still planned)

This is a planning document. For what exists today, read [ARCHITECTURE.md](ARCHITECTURE.md).
Parts of the earlier target are already built: the Flask-free core registry and typed `/api/v1`,
the contract and guard tests, the unprivileged web process with a root helper daemon over a Unix
socket, read-only rootfs, and the live SSE stream. The sections below cover only what remains
planned.

## Target shape: core as the installed product, interfaces as clients

Today the core runs inside the web process, and the web UI is the main interface. The target is a
core service that owns state, auth, operations and events, with clients talking to one contract:

```
  VPN server                                                      elsewhere
  ┌───────────────────────────────────────────────────────────┐
  │ opsdesk-agent (root)  ◀─unix─  opsdesk-core (unprivileged) │◀── HTTPS + token ── Windows app, CLI, scripts
  │   wg, firewall, dns,           API · auth · registry ·     │
  │   cert, backup, update         state · worker · events     │◀── unix socket ───── opsdesk-web (UI)
  └───────────────────────────────────────────────────────────┘     (same host, or remote over HTTPS)
```

- **Package split.** `opsdesk-core` (agent + core daemon, required) and `opsdesk-web` (UI,
  optional, depends on a compatible core). A headless install is valid; Docker gets the same
  split.
- **Core owns identity.** Accounts, 2FA, sessions and tokens live in the core. The web UI logs in
  through the core API and holds only a session reference.
- **Listeners.** A Unix socket for local clients with peer-credential identity, and a TLS listener
  bound to LAN/VPN with a pinned certificate and scoped tokens for remote clients.
- **One client port.** The web UI calls the core through a `CoreClient` interface with two
  adapters: `LocalCore` (in-process, today's behaviour and the demo) and `HttpCore` (Unix socket
  or HTTPS). Switching is configuration.
- **Versioning.** The API carries `schema` and `/api/v1`. Web UI and apps declare the minimum core
  API they need; an upgrade refuses an incompatible pair instead of breaking.
- **Live data.** The core publishes one event stream (SSE). The web UI proxies it to browsers;
  the Windows app subscribes directly.

## Isolation rules

1. **Own process, own user, own state.** `opsdesk-core` runs as its own user; only it reads the
   state database, `history.db`, secrets and config. The web UI and other clients have no
   filesystem access to them.
2. **No shared code at runtime.** Core imports no web/Flask/template code; interfaces import no
   core internals. The shared artefact is the published contract (OpenAPI plus a small generated
   client). `LocalCore` is a migration aid and is removed when `HttpCore` is the default.
3. **No shared state.** The web UI keeps only its cookie-session reference and UI preferences;
   accounts, 2FA, tokens, settings and history are core data reached through the API.
4. **One door.** Every capability is a core operation reachable through `/api/v1` (Unix socket or
   TLS); no second path (no direct database access, no helper calls, no file reads from
   interfaces).
5. **Least privilege inside the core.** The core daemon is unprivileged and confined; root work
   happens only in `opsdesk-agent`, which accepts only its closed command set from the core's uid.
6. **Fails closed and independent.** The core starts, collects, alerts and notifies with no
   interface installed. Interfaces degrade ("core unreachable", last known data) and never stop
   the core.
7. **Enforced by tests, not convention.** AST guards in both directions, an image test that core
   contains no web files and vice versa, and a test that runs the core with every interface
   package absent.

## What remains to build

- **Core daemon and client contract**: `HttpCore` over a Unix socket and TLS, hashed named scoped
  tokens, OpenAPI at `/api/v1/openapi.json`, per-token rate limits, `Idempotency-Key` for writes,
  one error shape. Breaking changes need `/api/v2`.
- **State database**: SQLite (`state.db`, WAL, one writer) for accounts, sessions, client
  metadata, invites, hosts, rules, settings, jobs and outbox, with forward-only migrations.
  `history.db` stays for time series. Import the existing JSON state once (keeping `.bak` files)
  and include it in a consistent backup snapshot (`VACUUM INTO`) instead of hand-copied files.
- **Events, audit and jobs**: one audit stream (action log, Activity and token use) keyed by
  actor, operation and result; domain events on an in-process bus and outbox feeding SSE, ntfy,
  webhooks and apps; long operations (backup, patch run, update, cert renew, discover, app
  installs) return a job id with state, progress, log tail and cancel.
- **Authz**: scopes (`read`, `write:<area>`, `admin`) enforced by the registry for every interface,
  in addition to the current browser sessions and optional TOTP.
- **Worker**: split the collector, alert evaluation, scheduler and job runner out of the web
  process so a web restart does not interrupt collection or long operations.
- **Helper decomposition**: split `opsdesk/helper.py` into agent modules and generate
  `opsdesk-remote` from the shared host/patching modules, keeping stdlib-only Python 3.9 support.
- **Interfaces**: CLI (`opsdesk <op> key=value --json`), web UI switched to the API contract, and
  the Windows app as planned (manifest, views, native blocks,
  tokens in Credential Manager).

## Decisions still open

1. Is a CLI worth it, or is the API plus the web UI and Windows app enough?
2. Which interface comes first after the core daemon: the Windows app screens or the CLI?
3. Should any existing feature be cut during the state/core regroup?
4. Do we keep a one-release `InProcessHelper` fallback when the core absorbs the worker, or cut
   over in one release with a tested upgrade path?

## Risks and mitigations

- **Privilege split and state migration break installs**: ship behind a config flag with an
  upgrade test, import idempotently, keep `.bak` files, and test restore from the current backup
  format.
- **Scope creep**: freeze features while the split is under way; a phase ships only when its exit
  criteria pass.
- **Small shared machine**: CI stays at 2 workers, and new tests replace rather than multiply old
  ones (the suite stays under 100 tests).
