# OpsDesk VPN: Core Operation Layer

`opsdesk/core/` is the Flask-free application core that owns domain operations, input validation, action logging, and cache invalidation. Web blueprints and `/api/v1` are thin adapters over `opsdesk.core.execute()`.

## Layers

```text
opsdesk/helper.py                 Root helper (privileged system ops, unchanged)
        ▲
opsdesk/services/*,               Services & stores (stateless helpers, SQLite / JSON stores)
opsdesk/*_store.py,
opsdesk/history.py
        ▲
opsdesk/core/*                    Core facade (Flask-free): OpContext, CoreError,
                                  @operation registry, execute(), describe_all()
        ▲
opsdesk/web/blueprints/*          Thin HTTP/HTML/JSON adapters (and future /api/v1)
```

- **Root helper (`opsdesk/helper.py`)**: runs privileged WireGuard, firewall, DNS, backup and patching commands; in the container `systemctl` is shimmed to `wg-quick` and there is no host systemd. Unchanged by the core layer.
- **Services & stores (`opsdesk/services/*`, `opsdesk/*_store.py`, `opsdesk/history.py`)**: reusable Flask-free service classes and SQLite/JSON persistence behind `Container`.
- **Core facade (`opsdesk/core/*`)**: Flask-free operations registered in `opsdesk.core.REGISTRY` with typed input/output dataclasses, `OpContext` (container, actor, client IP), and `CoreError(code, message, status)`. `execute()` invokes a registered handler, logs a `WARNING` on `CoreError`, and translates `HelperError` into `CoreError("helper_failed", ..., status=502)`.
- **Thin web blueprints (`opsdesk/web/blueprints/*`) & future `/api/v1`**: parse HTTP requests, build `OpContext` via `core_ctx()`, call `execute(...)`, and render HTML/redirects or JSON responses. No blueprint or other web module imports the helper, stores, or `history_store` directly (enforced by `tests/test_core_guard.py`). The guard's temporary allow-list is now empty; the only permitted exception is the container wiring in `web/factory.py`. The live-rate tracker (`RATES`) lives in `opsdesk/core/rates.py`.

## How to add an operation

1. Define frozen input and output dataclasses in the area module under `opsdesk/core/<area>.py`.
2. Decorate the handler `(ctx: OpContext, inp: MyInput) -> MyResult` with `@operation("<area>.<name>", mode="read"|"write", summary="...", input_type=..., output_type=..., errors=(...))`.
3. Validate inputs and raise `CoreError(code, message, status)` for domain or validation failures.
4. Record audit lines with `ctx.log_action(...)` and invalidate caches with `ctx.drop_state(...)` inside the operation.
5. Import the area module in `opsdesk/core/__init__.py` so it registers on import.
6. Regenerate the operations table below:

```sh
uv run python scripts/gen-core-docs.py
```

`tests/test_core_guard.py` verifies that `docs/CORE.md` stays in sync with `opsdesk.core.describe_all()`.

## Operations

<!-- BEGIN CORE OPERATIONS -->
| ID | Mode | Inputs | Errors | Summary |
| --- | --- | --- | --- | --- |
| `actions.preview` | read | `token?: str` | `invalid_token` | Read a signed one-tap alert action link without running it. |
| `actions.run` | write | `token?: str` | `invalid_token`, `action_failed` | Run a signed one-tap alert action (its fix, snooze, acknowledge). |
| `activity.client_history` | read | `name: str`, `range_key?: str` | — | Read one client's traffic chart (24h, 7d or 30d) and its recent online periods. |
| `activity.collect` | write | — | — | Run one minute-collector pass: sample the snapshot, detect events, collect host metrics, DNS counts and service checks, expire clients, evaluate and send alerts. |
| `activity.expire_clients` | write | — | — | Switch off clients whose expiry has passed, once each. |
| `activity.feed` | read | `client?: str`, `type?: str`, `machine?: str`, `month?: str` | — | Read the activity feed (filterable by client, event type or host) and the monthly usage report. |
| `agent.cancel_power` | write | `host_id: str`, `confirm?: str` | `not_found`, `not_supported`, `confirm_mismatch`, `not_connected`, `agent_failed`, `two_factor_required` | Cancel a restart or shutdown that is still waiting on a Windows PC. |
| `agent.lock` | write | `host_id: str`, `confirm?: str` | `not_found`, `not_supported`, `confirm_mismatch`, `not_connected`, `agent_failed`, `two_factor_required` | Lock the screen of a Windows PC. |
| `agent.restart` | write | `host_id: str`, `confirm?: str`, `delay?: int` | `not_found`, `not_supported`, `confirm_mismatch`, `not_connected`, `agent_failed`, `two_factor_required` | Restart a Windows PC after its name is typed to confirm (60 seconds' notice, or a delay). |
| `agent.shutdown` | write | `host_id: str`, `confirm?: str`, `delay?: int` | `not_found`, `not_supported`, `confirm_mismatch`, `not_connected`, `agent_failed`, `two_factor_required` | Shut a Windows PC down after its name was typed to confirm (60 seconds' notice). |
| `agent.updates_check` | write | `host_id: str`, `confirm?: str` | `not_found`, `not_supported`, `confirm_mismatch`, `not_connected`, `agent_failed`, `two_factor_required`, `invalid_input`, `already_running` | Ask a Windows PC to check Windows Update now. |
| `agent.updates_install` | write | `host_id: str`, `mode?: Literal['security', 'all', 'chosen']`, `ids?: tuple[str, ...]` | `not_found`, `not_supported`, `confirm_mismatch`, `not_connected`, `agent_failed`, `two_factor_required`, `invalid_input`, `already_running` | Install chosen Windows updates on a Windows PC without restarting it. |
| `ai.audit_status` | read | — | — | Read the progress of the running (or last) audit, for the live progress poll. |
| `ai.audit_view` | read | — | — | Read the audit page: settings, live progress, the latest report and past reports. |
| `ai.connect` | write | `provider?: str \| None`, `base_url?: str`, `api_key?: str` | `not_connected` | Save the provider (and a new key, if given), then load the models the key can use. |
| `ai.ready` | read | — | — | Which parts of the app can use AI now: connected, switched on, and within the monthly limit. |
| `ai.report` | read | `id: str` | `not_found` | Read one past audit report, with fix links added. |
| `ai.report_markdown` | read | `id: str` | `not_found` | Render one past audit report as a Markdown download. |
| `ai.save_settings` | write | `provider?: str`, `base_url?: str`, `audit_model?: str`, `nightly_model?: str`, `nightly?: bool`, `morning_time?: str`, `token_budget?: str`, `api_key?: str`, `clear_key?: bool` | `invalid_settings` | Validate and save the AI provider settings (a new provider, endpoint or key resets the models). |
| `ai.save_use` | write | `limit?: int`, `off?: list[str]` | `invalid_settings` | Save the monthly AI limit (tokens, 0 for none) and the parts of the app that may not use AI. |
| `ai.settings` | read | — | — | Read the AI provider settings (never the key), the loaded models, and where AI is used. |
| `ai.start_audit` | write | — | `audit_not_started` | Start one read-only AI audit in the background; returns its report id. |
| `ai.test` | write | `provider?: str \| None`, `base_url?: str \| None`, `audit_model?: str \| None`, `nightly_model?: str \| None`, `token_budget?: str \| None`, `api_key?: str` | — | Make one small request to the provider to check the settings and key (uses a few tokens). |
| `alerts.act` | write | `id: str`, `do: Literal['fix', 'snooze', 'ack', 'wake']`, `hours?: int` | `not_found`, `invalid_input`, `action_failed`, `busy` | Do something about an active alert: try its fix, snooze it, acknowledge it, or undo those. |
| `alerts.get` | read | — | — | Read alert settings (secrets withheld), the client names for the rules, and the last delivery. |
| `alerts.open` | read | `id: str` | — | One alert that is active now: what it said, the fix it can have, and where its log is. |
| `alerts.push_add` | write | `endpoint: str`, `p256dh: str`, `auth: str`, `name?: str` | `invalid_input` | Send alerts to this phone or browser as notifications. |
| `alerts.push_key` | write | — | `not_saved` | The public key a browser needs before it can take notifications (made on first use). |
| `alerts.push_remove` | write | `id: str` | `not_found` | Stop sending notifications to one phone or browser. |
| `alerts.save` | write | `submitted: dict[str, Any]` | `invalid_settings` | Validate and save alert destinations, events and cooldown. |
| `alerts.test` | write | `destination?: str` | `invalid_input` | Send a test alert to one destination, or every enabled one, and record the delivery. |
| `alerts.view` | read | — | — | The alerts record: destinations, events, defaults, retention and overriding devices. |
| `app.set_exit` | write | `exit?: str` | `forbidden`, `not_found`, `helper_failed` | Let an exit-scoped app token choose its own device's exit node. |
| `app.status` | read | `newest_app?: bool` | — | Read minimal health, alerts, device online state, and exit nodes for companion apps. |
| `app_tokens.create` | write | `name: str`, `password: str`, `expires_days?: int`, `code?: str`, `scope?: str`, `device?: str` | `invalid_input`, `rate_limited`, `invalid_password`, `invalid_code`, `limit_reached` | Create a read-only connected app token after password (and 2FA) check, returning it once. |
| `app_tokens.list` | read | — | — | List connected app tokens (metadata only, never hashes or tokens). |
| `app_tokens.revoke` | write | `id: str` | `not_found` | Revoke one connected app token by id. |
| `app_tokens.revoke_all` | write | — | `not_found` | Revoke every connected app token. |
| `ask.fix` | write | `id: str`, `turn: str`, `n?: int` | `not_found`, `action_failed`, `busy` | Do the fix that an answer offered (the n-th button), and say how it went. |
| `ask.remove` | write | `id: str` | `not_found` | Forget one question and its answers. |
| `ask.start` | write | `question: str`, `id?: str` | `invalid_input`, `not_ready`, `busy` | Ask a question, or a follow-up in the same chat; the answer comes as a job and changes nothing. |
| `ask.stop` | write | `id: str`, `turn: str`, `n?: int` | `not_found` | Stop looking for an answer. |
| `ask.view` | read | `id?: str` | — | Ask OpsDesk: whether it can answer, earlier questions, one of them in full, the last audit. |
| `attention.list` | read | — | — | List needs-attention findings (active and dismissed) with fix targets and the health headline. |
| `backup_plans.check` | write | `id: str` | `not_found`, `key_not_saved`, `busy` | Queue a check of one backup plan's stored copies right now. |
| `backup_plans.copies` | read | `id: str` | `not_found`, `unreachable` | List the stored copies of one backup plan and the space they use. |
| `backup_plans.history` | read | `plan_id?: str` | — | Newest 100 backup, check and restore runs, optionally filtered to one plan. |
| `backup_plans.key` | write | — | `not_found`, `confirm_needed` | Reveal the recovery key for all backups (needs recent confirmation when passkeys are on). |
| `backup_plans.key_saved` | write | — | `not_found` | Confirm that the recovery key has been saved safely so backup plans can run. |
| `backup_plans.list` | read | `id: str`, `copy: str`, `dir?: str` | `not_found`, `invalid_input`, `bad_path`, `unreachable` | List one folder level inside a stored backup copy. |
| `backup_plans.look` | read | `host_id: str` | `not_found`, `unreachable` | Inspect Docker stacks, physical disks and backup tools on one managed Linux server. |
| `backup_plans.pause` | write | `id: str`, `paused: bool` | `not_found` | Pause or resume scheduled backups for one plan. |
| `backup_plans.place_add` | write | `host_id: str`, `path: str` | `not_found`, `bad_path`, `invalid_input`, `unreachable` | Add a folder on a managed Linux server as a place where backups are kept. |
| `backup_plans.place_remove` | write | `place_id: str` | `not_found`, `in_use` | Remove a backup place (refused while any plan still uses it). |
| `backup_plans.remove` | write | `id: str`, `delete_copies?: bool`, `confirm?: str` | `not_found`, `confirmation_mismatch`, `busy`, `unreachable` | Remove a backup plan and optionally delete all of its copies at the place. |
| `backup_plans.restore` | write | `id: str`, `copy: str`, `include?: list[str]`, `host_id?: str`, `target?: str`, `in_place?: bool`, `confirm?: str` | `not_found`, `key_not_saved`, `busy`, `bad_path`, `confirmation_mismatch`, `invalid_input`, `not_supported` | Queue a restore from a stored copy into a new folder or in place. |
| `backup_plans.run` | write | `id: str` | `not_found`, `key_not_saved`, `busy` | Queue a backup run for one plan right now. |
| `backup_plans.save` | write | `name: str`, `kind: str`, `host_id: str`, `place_id: str`, `id?: str`, `stack?: str`, `paths?: list[str]`, `exclude?: list[str]`, `stop?: bool`, `every?: str`, `weekday?: int`, `at?: str`, `daily?: int`, `weekly?: int`, `monthly?: int` | `same_disk`, `not_found`, `unreachable`, `bad_path`, `invalid_input` | Create or update a backup plan for a Docker stack, folders or OpsDesk itself. |
| `backup_plans.stop_run` | write | `run_id: int` | `not_found` | Ask a waiting or running backup, check or restore job to stop. |
| `backup_plans.suggest` | read | `host_id: str`, `plan_id?: str` | `not_found`, `unreachable` | Folders on one managed Linux server that are worth a backup, with their size (up to 45 s). |
| `backup_plans.view` | read | — | — | Overview of backup places, plans, running jobs, recovery key state and unprotected stacks. |
| `backups.create` | read | — | `helper_failed` | Create and return a compressed backup archive of server configuration and state. |
| `backups.discard` | write | `backup_id: str` | `invalid_id` | Discard a staged uploaded backup without making any changes. |
| `backups.preview` | read | `backup_id: str` | `invalid_id`, `helper_failed` | Preview the contents and diff of a staged or automatic backup before restoring. |
| `backups.restore` | write | `backup_id: str`, `ack?: bool` | `invalid_id`, `not_confirmed`, `helper_failed` | Restore a staged or automatic backup, saving the current state first. |
| `backups.stage` | write | `data: bytes` | `empty_file`, `too_large`, `invalid_backup` | Validate and stage an uploaded backup archive for restore preview. |
| `client.report_error` | write | `where: str`, `message: str`, `stack?: str`, `version?: str`, `app?: str` | `invalid_input` | Write an error the interface ran into to the server's log (rate-limited, always ok). |
| `clients.add` | write | `name: str`, `profile: str`, `expiry?: str`, `at?: str`, `create_invite?: bool` | `invalid_name`, `invalid_profile`, `invalid_expiry`, `helper_failed` | Create a new WireGuard VPN client profile with optional expiry and invite link. |
| `clients.bulk` | write | `action: str`, `names: tuple[str, ...]`, `expiry?: str`, `at?: str`, `confirm?: str` | `invalid_action`, `empty_selection`, `invalid_expiry`, `confirmation_mismatch` | Run a bulk action (enable, disable, expiry, rewrite-dns, remove) across selected clients. |
| `clients.disable` | write | `name: str` | `invalid_name`, `helper_failed` | Disable a VPN client and revoke any active invite links. |
| `clients.enable` | write | `name: str`, `expiry?: str`, `at?: str` | `invalid_name`, `expired`, `invalid_expiry`, `helper_failed` | Enable a disabled VPN client, updating expiry first if it expired. |
| `clients.export_csv` | read | `names?: tuple[str, ...]` | `helper_failed` | Export all or selected VPN clients to CSV text. |
| `clients.get_config` | read | `name: str`, `log_as?: str` | `invalid_name`, `not_found`, `own_key` | Read a client's WireGuard configuration text. |
| `clients.list` | read | `with_spark?: bool`, `now?: float \| None` | `helper_failed` | List all VPN clients with live status, metadata, traffic, and interface uptime. |
| `clients.pc_code` | write | `name: str`, `password: str`, `code?: str` | `invalid_input`, `rate_limited`, `invalid_password`, `invalid_code` | Make a one-time code that connects a Windows PC with the app, after password and 2FA. |
| `clients.remove` | write | `name: str`, `confirm: str` | `invalid_name`, `confirmation_mismatch`, `helper_failed` | Permanently remove a VPN client, its metadata, and its invite links. |
| `clients.rename` | write | `name: str`, `display_name?: str` | `invalid_name`, `not_found`, `helper_failed` | Set or clear a client's display name. |
| `clients.set_details` | write | `name: str`, `note?: str`, `owner?: str` | `invalid_name`, `not_found`, `helper_failed` | Save a client's note and owner metadata. |
| `clients.set_expiry` | write | `name: str`, `expiry?: str`, `at?: str` | `invalid_name`, `invalid_expiry` | Set or clear a client's automatic expiry timestamp. |
| `clients.set_lan_access` | write | `name: str`, `enabled: bool` | `invalid_name`, `not_split_client`, `lan_access_disabled`, `helper_failed`, `remote_failed` | Let one client reach this server's LAN, or stop it; a managed server is changed directly. |
| `clients.set_place` | write | `host: str`, `place?: str` | `invalid_host` | Name or clear the friendly label for a public connection endpoint host. |
| `clients.set_tunnel` | write | `name: str`, `tunnel: str` | `invalid_name`, `invalid_tunnel`, `not_found`, `helper_failed` | Record a client's tunnel type label (full or split). |
| `clients.set_type` | write | `name: str`, `device_type: str` | `invalid_name`, `invalid_type`, `not_found`, `helper_failed` | Set a client's device type metadata. |
| `clients.set_usage_cap` | write | `name: str`, `cap_gib?: str` | `invalid_name`, `not_found`, `invalid_cap`, `helper_failed` | Set or clear a client's optional monthly data usage cap. |
| `clients.sheet_live` | read | `name: str` | `invalid_name`, `not_found`, `unavailable` | Read one client's sheet-refresh payload: cached base data plus live up/down rates. |
| `cloudflare.change` | write | `zone: str`, `changes: list[dict[str, Any]]` | `helper_failed`, `invalid_input`, `not_editable`, `not_found`, `changed`, `key_refused`, `rate_limited`, `refused`, `unreachable`, `reply_cut`, `page_limit`, `save_failed`, `outcome_unknown` | Create, update or delete up to 100 DNS records in one all-or-nothing Cloudflare batch. |
| `cloudflare.export` | read | `zone: str` | `helper_failed`, `invalid_input`, `not_found`, `key_refused`, `rate_limited`, `refused`, `unreachable`, `reply_cut`, `page_limit` | Export one Cloudflare zone as a BIND zone file text. |
| `cloudflare.history` | read | `zone: str` | `helper_failed`, `invalid_input`, `not_found`, `key_refused`, `rate_limited`, `refused`, `unreachable`, `reply_cut`, `page_limit` | Read the last 20 changes made to one Cloudflare zone and whether each was undone. |
| `cloudflare.key_add` | write | `label: str`, `token?: str` | `helper_failed`, `invalid_input`, `not_editable`, `not_found`, `changed`, `key_refused`, `rate_limited`, `refused`, `unreachable`, `reply_cut`, `page_limit`, `save_failed`, `outcome_unknown` | Test and save an account Cloudflare key that reaches at least one zone. |
| `cloudflare.key_remove` | write | `id: str` | `helper_failed`, `invalid_input`, `not_editable`, `not_found`, `changed`, `key_refused`, `rate_limited`, `refused`, `unreachable`, `reply_cut`, `page_limit`, `save_failed`, `outcome_unknown` | Remove OpsDesk's saved copy of an account Cloudflare key. |
| `cloudflare.key_rename` | write | `id: str`, `label: str` | `helper_failed`, `invalid_input`, `not_editable`, `not_found`, `changed`, `key_refused`, `rate_limited`, `refused`, `unreachable`, `reply_cut`, `page_limit`, `save_failed`, `outcome_unknown` | Rename a saved account Cloudflare key. |
| `cloudflare.keys` | read | — | `helper_failed`, `invalid_input`, `not_found`, `key_refused`, `rate_limited`, `refused`, `unreachable`, `reply_cut`, `page_limit` | List saved Cloudflare account keys and read-only certificate keys, without their values. |
| `cloudflare.records` | read | `zone: str`, `fresh?: bool` | `helper_failed`, `invalid_input`, `not_found`, `key_refused`, `rate_limited`, `refused`, `unreachable`, `reply_cut`, `page_limit` | List every public DNS record in one Cloudflare zone with warnings for important names. |
| `cloudflare.undo` | write | `zone: str`, `change: str` | `helper_failed`, `invalid_input`, `not_editable`, `not_found`, `changed`, `key_refused`, `rate_limited`, `refused`, `unreachable`, `reply_cut`, `page_limit`, `save_failed`, `outcome_unknown` | Undo one earlier Cloudflare change, with the same changed-record check. |
| `cloudflare.zones` | read | `fresh?: bool` | `helper_failed`, `invalid_input`, `not_found`, `key_refused`, `rate_limited`, `refused`, `unreachable`, `reply_cut`, `page_limit` | List reachable Cloudflare zones with edit permission, internal domains and key problems. |
| `daily.latest` | read | — | — | Read the daily news: a few lines, the last day's figures and where addresses are based. |
| `daily.network` | read | — | — | Read the VPN's data of the last 24 hours: per hour, and the devices that used the most. |
| `daily.refresh` | write | — | `busy`, `too_soon` | Request a fresh daily news summary from the last 24 hours. |
| `devices.detail` | read | `id: str` | `not_found` | Read the full per-tab detail for one device (health, VPN, updates and shares, without secrets). |
| `devices.get` | read | `id: str` | `not_found` | One device by id (a VPN client's name, or host-<id> for a machine without one). |
| `devices.list` | read | — | — | Every device (VPN clients and managed machines, merged) with its one state. |
| `dns.allow_site` | write | `name: str` | `invalid_site`, `helper_failed` | Add one domain name to the DNS ad-blocking allowlist. |
| `dns.check` | read | `servers: tuple[str, ...]`, `test_name?: str` | `helper_failed` | Test reachability of one or more DNS servers against a test domain. |
| `dns.fix_stale` | write | — | `helper_failed` | Rewrite the DNS line of client configs whose DNS differs from the server's. |
| `dns.lists_update` | write | — | `helper_failed` | Download and rebuild the configured DNS ad-blocking lists. |
| `dns.lookup` | read | `name: str` | `lookup_failed` | Check whether a domain is blocked, allowed, or resolved by the VPN DNS server. |
| `dns.pause` | write | `choice: str` | `invalid_choice`, `helper_failed` | Pause DNS ad blocking for a chosen duration, or resume it immediately. |
| `dns.rewrite` | write | `clients: tuple[str, ...]` | `invalid_clients`, `helper_failed` | Rewrite the DNS line of selected client configurations to match the server. |
| `dns.save` | write | `dns1: str`, `dns2?: str`, `override?: bool`, `test_name?: str` | `helper_failed` | Save the default primary and secondary DNS servers for new clients. |
| `dns.server_save` | write | `part: str`, `upstreams?: tuple[str, ...]`, `blocking?: bool`, `nightly?: bool`, `lists?: tuple[str, ...]`, `allow?: tuple[str, ...]` | `invalid_part`, `helper_failed` | Save one section (upstreams, blocking, or allowlist) of dnsmasq DNS server settings. |
| `dns.zone_add_record` | write | `name: str`, `answer: str`, `rtype?: str` | `helper_failed` | Add a manual DNS record to the internal VPN zone. |
| `dns.zone_apply_client_dns` | write | `clients?: tuple[str, ...]`, `split_clients?: tuple[str, ...]` | `invalid_name`, `zone_not_set`, `helper_failed` | Point client DNS at the server VPN address and rewrite selected client configs with the zone. |
| `dns.zone_delete_record` | write | `name: str`, `answer?: str` | `helper_failed` | Delete a manual DNS record from the internal VPN zone. |
| `dns.zone_disable` | write | — | `helper_failed` | Disable the internal VPN DNS zone. |
| `dns.zone_enable` | write | `zone?: str` | `helper_failed` | Enable the internal VPN DNS zone and reconcile automatic client records. |
| `dns.zone_reconcile` | write | — | `helper_failed` | Reconcile automatic internal DNS zone records against current WireGuard clients. |
| `dns.zone_update_record` | write | `name: str`, `answer?: str`, `new_name?: str`, `new_answer?: str`, `rtype?: str` | `not_found`, `helper_failed` | Edit one internal DNS record in one step, keeping the old record when the new one is refused. |
| `docker.act` | write | `host_id: str`, `name: str`, `act: Literal['start', 'stop', 'restart']` | `not_found`, `invalid_input`, `not_supported`, `docker_failed` | Start, stop or restart a container, and say how it is three seconds later. |
| `docker.containers` | read | `host_id: str`, `stats?: bool` | `not_found`, `not_supported`, `docker_failed` | Every container on one server, with processor and memory use when asked for. |
| `docker.logs` | read | `host_id: str`, `name: str`, `lines?: int`, `since?: str` | `not_found`, `invalid_input`, `not_supported`, `docker_failed` | The last lines of a container's log, or those since a moment. |
| `docker.servers` | read | — | — | Managed servers whose containers can be asked for. |
| `docker.stack` | read | `host_id: str`, `name: str` | `not_found`, `invalid_input`, `not_supported`, `docker_failed`, `two_factor_required` | One stack's compose file, the names in its env file (never the values), which came from the vault, and its containers. |
| `docker.stack_change` | write | `host_id: str`, `name: str`, `compose?: str`, `env?: str \| None`, `accepted_risks?: list[str]`, `env_set?: dict[str, str]`, `env_unset?: list[str]`, `vault_refs?: dict[str, Any]` | `not_found`, `invalid_input`, `not_supported`, `docker_failed`, `two_factor_required`, `risks_not_accepted`, `port_in_use` | Change a stack's compose file; if it runs it restarts, and a failure puts the old one back. |
| `docker.stack_check` | write | `host_id: str`, `name: str`, `compose: str`, `env?: str \| None`, `env_set?: dict[str, str]`, `env_unset?: list[str]` | `not_found`, `invalid_input`, `not_supported`, `docker_failed`, `two_factor_required` | Read a compose file on the server and report its services, ports and risks, keeping nothing. |
| `docker.stack_create` | write | `host_id: str`, `name: str`, `compose: str`, `env?: str`, `accepted_risks?: list[str]`, `env_set?: dict[str, str]`, `env_unset?: list[str]`, `vault_refs?: dict[str, Any]` | `not_found`, `invalid_input`, `not_supported`, `docker_failed`, `two_factor_required`, `risks_not_accepted`, `port_in_use` | Make a new stack from a compose file and start it, never over one that exists. |
| `docker.stack_remove` | write | `host_id: str`, `name: str`, `confirm: str`, `volumes?: bool` | `not_found`, `invalid_input`, `not_supported`, `docker_failed`, `two_factor_required`, `confirm_mismatch` | Remove a stack after its name was typed, keeping its volumes and data unless asked. |
| `docker.stack_start` | write | `host_id: str`, `name: str`, `accepted_risks?: list[str]` | `not_found`, `invalid_input`, `not_supported`, `docker_failed`, `two_factor_required`, `risks_not_accepted`, `port_in_use` | Start a stack OpsDesk made, after reading its file again. |
| `docker.stack_stop` | write | `host_id: str`, `name: str` | `not_found`, `invalid_input`, `not_supported`, `docker_failed` | Stop every container of a stack OpsDesk made. |
| `docker.stacks` | read | `host_id: str` | `not_found`, `invalid_input`, `not_supported`, `docker_failed` | The stacks OpsDesk made on one server, with their containers. |
| `domains.add` | write | `domain: str`, `token?: str`, `no_certificate?: bool`, `devices?: bool` | `helper_failed` | Add an internal domain after testing its Cloudflare key (or, without one, the saved keys). |
| `domains.certificate` | write | `domain: str` | `helper_failed` | Get or renew one domain's Let's Encrypt certificate (*.domain and domain). |
| `domains.certificate_files` | write | `domain: str` | `helper_failed` | A domain's certificate and private key as text, to use on another machine (logged). |
| `domains.list` | read | — | `helper_failed` | Internal domains with their names, Cloudflare key (has_key only) and certificate. |
| `domains.remove` | write | `domain: str` | `helper_failed` | Remove a further domain with its names, key and certificate. |
| `domains.set` | write | `domain: str`, `devices?: bool` | `helper_failed` | Choose whether device names answer in a further domain too. |
| `domains.set_key` | write | `domain: str`, `token?: str` | `helper_failed` | Replace a domain's Cloudflare key; it is kept only when it can change that domain. |
| `explain.start` | write | `kind: str`, `ref: str` | `not_found`, `invalid_input`, `not_ready`, `busy` | Explain one thing with AI as a job: what happened, why and what to do. |
| `explain.view` | read | `kind: str`, `ref: str` | — | The last explanation of one thing (an alert, finding, update run, container, service or error). |
| `files.delete` | write | `kind: str`, `items: tuple[str, ...]`, `cid?: str`, `bucket?: str` | `not_found`, `invalid_input`, `invalid_name`, `invalid_bucket`, `exists`, `too_many`, `too_large`, `transfer_failed`, `no_space`, `s3_error`, `sftp_error`, `host_key_changed`, `two_factor_required` | Delete files and folders with everything inside them. |
| `files.list` | read | `kind: str`, `cid?: str`, `path?: str` | `not_found`, `invalid_input`, `invalid_name`, `invalid_bucket`, `exists`, `too_many`, `too_large`, `transfer_failed`, `no_space`, `s3_error`, `sftp_error`, `host_key_changed`, `two_factor_required` | List one folder of this server's files or of an SFTP server, with file details. |
| `files.mkdir` | write | `kind: str`, `path: str`, `name: str`, `cid?: str`, `bucket?: str` | `not_found`, `invalid_input`, `invalid_name`, `invalid_bucket`, `exists`, `too_many`, `too_large`, `transfer_failed`, `no_space`, `s3_error`, `sftp_error`, `host_key_changed`, `two_factor_required` | Create a folder on this server, an SFTP server or an S3 store. |
| `files.names_taken` | read | `kind: str`, `path: str`, `names: tuple[str, ...]`, `cid?: str`, `bucket?: str` | `not_found`, `invalid_input`, `invalid_name`, `invalid_bucket`, `exists`, `too_many`, `too_large`, `transfer_failed`, `no_space`, `s3_error`, `sftp_error`, `host_key_changed`, `two_factor_required` | Say which file names are already in a folder and a free name for each. |
| `files.paste` | write | `kind: str`, `items: tuple[str, ...]`, `dest_kind: str`, `dest_path: str`, `cid?: str`, `bucket?: str`, `dest_cid?: str`, `dest_bucket?: str`, `move?: bool`, `on_conflict?: str` | `not_found`, `invalid_input`, `invalid_name`, `invalid_bucket`, `exists`, `too_many`, `too_large`, `transfer_failed`, `no_space`, `s3_error`, `sftp_error`, `host_key_changed`, `two_factor_required` | Copy or move files and folders to a folder in the same or another store, in the background. |
| `files.rename` | write | `kind: str`, `item: str`, `name: str`, `cid?: str`, `bucket?: str` | `not_found`, `invalid_input`, `invalid_name`, `invalid_bucket`, `exists`, `too_many`, `too_large`, `transfer_failed`, `no_space`, `s3_error`, `sftp_error`, `host_key_changed`, `two_factor_required` | Rename one file or folder where it is, never over something else. |
| `files.search` | read | `kind: str`, `cid: str`, `query: str`, `bucket?: str`, `path?: str`, `limit?: int` | `not_found`, `invalid_input`, `invalid_bucket`, `s3_error`, `sftp_error`, `host_key_changed`, `two_factor_required` | Find files and folders by name under an S3 prefix or SFTP folder (bounded scan). |
| `files.size` | read | `kind: str`, `items: tuple[str, ...]`, `cid?: str`, `bucket?: str` | `not_found`, `invalid_input`, `invalid_name`, `invalid_bucket`, `exists`, `too_many`, `too_large`, `transfer_failed`, `no_space`, `s3_error`, `sftp_error`, `host_key_changed`, `two_factor_required` | Count the files and bytes in a selection of files and folders. |
| `files.transfer` | write | `src_kind: str`, `src_cid: str`, `src_path: str`, `dst_kind: str`, `dst_cid: str`, `dst_path: str`, `src_bucket?: str`, `dst_bucket?: str`, `move?: bool`, `overwrite?: bool` | `not_found`, `invalid_input`, `missing_key`, `invalid_bucket`, `exists`, `transfer_failed`, `s3_error`, `sftp_error`, `host_key_changed`, `two_factor_required` | Copy or move one file between any two S3 or SFTP locations (not folders). |
| `files.upload_abort` | write | `id: str` | `not_found` | Stop an upload and remove what it had stored. |
| `files.upload_finish` | write | `id: str` | `not_found`, `invalid_input`, `invalid_name`, `exists`, `transfer_failed`, `s3_error`, `sftp_error`, `two_factor_required` | Check an uploaded file's size and give it its name. |
| `files.upload_start` | write | `kind: str`, `name: str`, `size: int`, `cid?: str`, `bucket?: str`, `path?: str` | `not_found`, `invalid_input`, `invalid_name`, `exists`, `transfer_failed`, `s3_error`, `sftp_error`, `two_factor_required`, `host_key_changed`, `too_large` | Start uploading one file: then send it in pieces to /api/v1/files/upload/<id> and finish it. |
| `files.upload_status` | read | `id: str` | — | How much of an upload is stored, to carry on after a dropped connection. |
| `healing.choices` | read | `host_id: str` | `not_found`, `helper_failed` | What a rule can restart or clear on one server, asked live. |
| `healing.list` | read | — | — | The self-healing rules, each with the last fix it tried. |
| `healing.remove` | write | `rule_id: str` | `not_found` | Remove a self-healing rule. |
| `healing.save` | write | `kind: str`, `fix: str`, `host_id: str`, `target?: str`, `name?: str`, `minutes?: int`, `pct?: int`, `id?: str` | `invalid_input` | Add a self-healing rule, or change one. |
| `healing.suggest` | read | — | — | Rules that fit your servers: apps that can be restarted, disks that can be cleared. |
| `healing.switch` | write | `rule_id: str`, `on: bool` | `not_found` | Turn a self-healing rule on or off. |
| `healing.try` | write | `rule_id: str` | `not_found`, `busy` | Do a rule's fix now, in the background, and check that it works. |
| `health.status` | read | — | — | Summarise whether the WireGuard interface is up, for the header health pill. |
| `home.forget_device` | write | `id: str` | `not_found` | Take a device off the map; if it comes back it counts as new. |
| `home.look` | write | — | `busy` | Look at the home network now, as a job. |
| `home.map` | read | — | — | Everything on the home network and the VPN, and how it is connected. |
| `home.save_device` | write | `id: str`, `label?: str`, `type?: str` | `not_found`, `invalid_input` | Say that a device on the home network is yours, and what it is called and is. |
| `home.set_net` | write | `id: str`, `enabled: bool` | `not_found`, `busy` | Look at a home network every two minutes, or stop. |
| `home.wake` | write | `id: str` | `not_found`, `not_supported`, `busy` | Send the signal that wakes a sleeping computer, and wait for it as a job. |
| `insights.dismiss` | write | `id: str` | `not_found` | Dismiss a finding until its situation changes. |
| `insights.report` | read | — | — | Read the needs-attention findings, dismissed findings and setup checklist (cached 30 s). |
| `insights.restore` | write | `id: str` | `not_found` | Bring a dismissed finding back. |
| `invites.create` | write | `name: str`, `ttl?: str` | `invalid_name`, `not_found`, `helper_failed` | Create a one-time invite link for an existing VPN client. |
| `invites.get_config` | read | `token: str`, `granted_at?: int`, `log_as?: str` | `not_found`, `forbidden`, `helper_failed` | Fetch a client's WireGuard config for a granted invite session. |
| `invites.lookup` | read | `token: str` | `not_found` | Look up a public invite link's metadata and state without consuming it. |
| `invites.open` | write | `token: str`, `user_agent?: str` | `not_found` | Redeem an active one-time invite link, marking it used. |
| `invites.revoke` | write | `name: str` | `invalid_name` | Revoke a VPN client's active invite link if one exists. |
| `jobs.list` | read | — | — | Long work (app installs, reboots, mounts, transfers) with its state; live as `job` events. |
| `links.list` | read | — | `helper_failed` | Exit nodes, LANs offered by managed servers, and which device uses which exit. |
| `links.node_facts` | read | `name: str` | `not_managed`, `remote_failed` | What a managed server could offer: its internet connection, and the private networks it is on. |
| `links.provider_add` | write | `kind: str`, `place?: str`, `username?: str`, `password?: str`, `name?: str`, `file?: str` | `bad_file`, `invalid_input`, `provider_failed`, `helper_failed` | Add a public VPN provider as an exit node, with an account or with its WireGuard file. |
| `links.provider_places` | read | — | `provider_failed` | The places Private Internet Access offers, and whether an account is saved. |
| `links.provider_remove` | write | `name: str` | `helper_failed` | Remove a public VPN provider; its devices go out through this server again. |
| `links.set_exit` | write | `device: str`, `node?: str`, `fallback?: bool \| None` | `not_found`, `is_server`, `helper_failed` | Send one device's internet out through an exit node, or (no node) through this server again. |
| `links.set_node` | write | `name: str`, `exit?: bool`, `lans?: tuple[str, ...]` | `not_managed`, `remote_failed`, `helper_failed` | Choose what a managed server offers VPN devices: its internet connection, its LANs, or nothing. |
| `local.browse` | read | `path?: str` | `not_found`, `invalid_input` | List a folder under the server's files folder. |
| `local.delete` | write | `path: str`, `confirm?: str` | `not_found`, `invalid_input`, `confirmation_mismatch` | Delete a file or folder in the server's files folder after typed confirmation. |
| `local.mkdir` | write | `path: str`, `name: str` | `not_found`, `invalid_input`, `exists` | Create a folder under the server's files folder. |
| `local.rename` | write | `path: str`, `new_path: str`, `overwrite?: bool` | `not_found`, `invalid_input`, `exists` | Rename or move a file or folder inside the server's files folder. |
| `logs.list` | read | `app?: str`, `device?: str`, `level?: str`, `q?: str`, `before?: int`, `after?: int`, `limit?: int` | `invalid_input`, `forbidden` | Read the central log newest first with filters for app, device, level and text |
| `logs.send` | write | `app: str`, `lines: tuple[dict[str, Any], ...]`, `version?: str`, `device?: str` | `invalid_input`, `busy`, `forbidden` | Accept log lines from the Windows or Android app, with repeats safe to send again |
| `machines.ack` | write | `host_id: str`, `key: str`, `by?: str` | `not_found` | Acknowledge an active host alert so it stays quiet until it clears. |
| `machines.chart` | read | `host_id: str`, `range_key?: str`, `metric?: str` | `not_found` | Read one host's chart data for a metric (cpu, mem, disk, load) and range (1h, 24h, 7d). |
| `machines.fleet` | read | — | — | Read the fleet overview: every host's state, fleet alert defaults and history storage. |
| `machines.host` | read | `host_id: str`, `range_key?: str`, `metric?: str` | `not_found` | Read one host's live view: tiles, services, processes, active alerts, rules and a chart. |
| `machines.save_fleet_rules` | write | `rules: dict[str, str]` | `invalid_rules` | Validate and save the fleet-wide alert rule defaults. |
| `machines.save_host_rules` | write | `host_id: str`, `rules: dict[str, str]` | `not_found`, `invalid_rules` | Validate and save one host's alert rules. |
| `machines.save_retention` | write | `raw_hours?: str`, `hourly_days?: str`, `prune?: bool` | `invalid_retention` | Save how long raw and hourly host samples are kept, optionally pruning now. |
| `machines.snooze` | write | `host_id: str`, `minutes?: str`, `reason?: str`, `clear?: bool` | `not_found`, `invalid_minutes` | Pause a host's alerts for 1-10080 minutes, or resume them. |
| `morning.send` | write | — | `send_failed` | Write and send a morning summary now. |
| `mounts.apply` | write | `mount_id?: str`, `source_host_id?: str`, `source_path?: str`, `dest_host_id?: str`, `dest_path?: str`, `protocol?: str`, `access?: str`, `owner_user?: str`, `permanent?: str`, `boot_only_vpn?: str`, `overwrite?: str`, `rw_ack?: str` | `review_expired`, `invalid_mount`, `helper_failed` | Set up the reviewed mount: re-plan from both hosts, then run the job in the background. |
| `mounts.browse` | read | `host?: str`, `path?: str` | `host_not_found`, `helper_failed` | List the folders at a path on a managed host. |
| `mounts.check` | write | `mount_id: str` | `not_found`, `check_failed` | Re-check whether a mount is working and record its state. |
| `mounts.detail` | read | `mount_id: str` | `not_found` | Read one mount's state; a removed mount returns no row. |
| `mounts.drive_panels` | read | `mount_id?: str`, `source_host_id?: str`, `source_path?: str`, `dest_host_id?: str`, `dest_path?: str`, `protocol?: str`, `access?: str`, `owner_user?: str`, `permanent?: str`, `boot_only_vpn?: str`, `overwrite?: str`, `rw_ack?: str` | — | Read the drive space of the chosen source and destination servers. |
| `mounts.drives` | read | `host?: str`, `path?: str` | `host_not_found` | Read the drive-space table for one managed host and folder. |
| `mounts.facts` | read | `host?: str`, `path?: str` | `host_not_found`, `helper_failed` | Read the facts about a folder on a managed host (free space, services, addresses). |
| `mounts.hosts` | read | — | — | List the managed hosts a mount can be shared between. |
| `mounts.list` | read | — | — | List all mounts with the managed hosts they connect. |
| `mounts.plan` | write | `mount_id?: str`, `source_host_id?: str`, `source_path?: str`, `dest_host_id?: str`, `dest_path?: str`, `protocol?: str`, `access?: str`, `owner_user?: str`, `permanent?: str`, `boot_only_vpn?: str`, `overwrite?: str`, `rw_ack?: str` | `invalid_mount`, `helper_failed` | Build and review the exact plan for a new mount without changing anything. |
| `mounts.remove` | write | `mount_id: str` | `not_found`, `remove_failed` | Remove a mount from both servers in the background; no data is deleted. |
| `network.adopt_c2c` | write | `ack?: bool` | `not_confirmed`, `helper_failed` | Adopt a hand-made wg0.conf client-to-client rule into app management. |
| `network.apply` | write | `lan_access: bool`, `client_to_client: bool`, `lan_subnet?: str`, `split_clients?: tuple[str, ...]`, `exact?: bool` | `invalid_client`, `helper_failed` | Apply LAN access, client-to-client, LAN subnet, and split-client settings. |
| `network.services` | read | — | — | Every service check with its one state and when it was last checked. |
| `network.summary` | read | — | — | The network record: VPN server, DNS, LAN access and services, each with its one state. |
| `network.test_host` | read | `host: str`, `port: str` | `test_failed` | Test TCP reachability to a LAN host and port from the VPN server. |
| `news.world` | read | — | — | Read the latest world news headlines |
| `online.apps` | read | `host_id: str` | `invalid_input`, `not_found`, `taken`, `not_reachable`, `helper_failed` | The apps with an open port on one server, each tested over the VPN from here. |
| `online.remove` | write | `id: str` | `invalid_input`, `not_found`, `taken`, `not_reachable`, `helper_failed` | Take a site off the internet and remove the DNS record OpsDesk made for it. |
| `online.save` | write | `id: str`, `name: str`, `zone: str`, `host_id: str`, `app: str`, `port: int`, `scheme: str`, `insecure: bool`, `access: str`, `on: bool`, `address?: str` | `invalid_input`, `not_found`, `taken`, `not_reachable`, `helper_failed` | Add or change a site: test the route, get the certificate, set the DNS record and forwarding. |
| `online.switch` | write | `on: bool` | `invalid_input`, `not_found`, `taken`, `not_reachable`, `helper_failed` | Turn public access on, making the missing DNS records, or off, removing the ones OpsDesk made. |
| `online.test` | read | `host_id: str`, `port: int`, `scheme?: str`, `address?: str` | `invalid_input`, `not_found`, `taken`, `not_reachable`, `helper_failed` | Try one port of a server over the VPN from here, over http, https or both. |
| `online.view` | read | — | `invalid_input`, `not_found`, `taken`, `not_reachable`, `helper_failed` | The sites put online, the domains and servers to choose from, and who was turned away today. |
| `patching.adopt` | write | `host_id: str`, `form: dict[str, str]`, `ack?: bool` | `not_found`, `ack_required`, `invalid_input`, `helper_failed` | Adopt the host's hand-made update automation under OpsDesk's policy. |
| `patching.discover` | write | — | `helper_failed` | Check which VPN clients answer SSH, as candidates to manage. |
| `patching.disk_clean` | write | `host_id: str` | `not_found`, `helper_failed` | Clear old Docker images that nothing uses to free disk space on a server. |
| `patching.disk_preview` | read | `host_id: str` | `not_found`, `helper_failed` | Count old Docker images that could be cleared to free disk space on a server. |
| `patching.drives_setup` | write | `host_id: str` | `not_found`, `helper_failed` | Install smartmontools on a server, so its drives' own health reports can be read. |
| `patching.dryrun` | read | `host_id: str`, `mode?: str` | `not_found`, `invalid_input`, `helper_failed` | Show what an update run would change on the host, without changing anything. |
| `patching.enrol` | write | `address: str`, `name?: str`, `ssh_user?: str`, `fingerprint?: str`, `ssh_port?: str`, `ack_fingerprint?: bool`, `ack_key?: bool`, `bootstrap_key?: str`, `bootstrap_pem?: str` | `ack_fingerprint_required`, `bootstrap_failed`, `ack_key_required`, `enrol_failed` | Enrol another host for agentless patching after its SSH fingerprint is confirmed. |
| `patching.enrol_check` | write | `address: str`, `ssh_user?: str`, `ssh_port?: str` | `check_failed` | Read a server's SSH host key and list the ways to give OpsDesk access, before enrolling it. |
| `patching.freeze_add` | write | `start: str`, `end: str`, `reason: str` | `invalid_input` | Add a freeze period: no automatic patching or reboots; manual runs need a reason. |
| `patching.freeze_delete` | write | `freeze_id: int` | `not_found` | Remove a freeze period (hosts get their own automatic updates back). |
| `patching.guest_confirm` | write | `host_id: str`, `choice: str` | `not_found`, `invalid_input` | Confirm or correct which Proxmox guest this host is (or that it is none). |
| `patching.join_client` | write | `name: str`, `lan_ip?: str` | `invalid_name`, `helper_failed` | Create a new VPN client for a machine that will then be enrolled. |
| `patching.join_peer` | write | `code: str`, `remote_addr: str`, `body?: str`, `enrol_base?: str` | `refused`, `helper_failed` | Public: a joining machine gets its split-tunnel VPN profile (once per code). |
| `patching.join_start` | write | `name: str`, `mode?: Literal['lan', 'internet', 'sealed']` | `invalid_name`, `name_taken`, `no_public_address`, `helper_failed` | Start a one-command join for a machine that is not on the VPN yet; returns its code. |
| `patching.keep_own_updates` | write | `host_id: str` | `not_found` | Let the host keep its own update setup; OpsDesk only reports on it. |
| `patching.onboard_finish` | write | `code: str` | — | The device reported in: check its SSH host key, then enrol it and collect a status. |
| `patching.onboard_report` | write | `code: str`, `remote_addr: str`, `body: str` | — | Public: the device reports its SSH host keys over the pinned channel. |
| `patching.onboard_simulate` | write | `code: str` | `not_found` | Demo backend only: stand in for running the onboarding command on the device. |
| `patching.onboard_start` | write | `address: str`, `name?: str` | `invalid_input`, `outside_subnet`, `already_managed` | Start a one-command onboarding for a VPN device and return its code. |
| `patching.onboard_status` | read | `code: str` | `not_found` | An onboarding or join code's progress, with the command to run on the machine. |
| `patching.overview` | read | — | — | Everything on the Updates overview: servers, packages, containers, attention, calendar and history. |
| `patching.policies_fleet` | read | — | — | The update policy of every managed host: what installs, when, reboot, wave, who owns updates. |
| `patching.policy_assign` | write | `host_id: str`, `policy_id: str`, `actor?: str` | `not_found`, `invalid_input`, `helper_failed` | Assign a saved patch policy to the host and write it there. |
| `patching.policy_save` | write | `host_id: str`, `form: dict[str, str]`, `ack_local_reboot?: bool`, `ack_engine?: bool` | `not_found`, `invalid_input`, `ack_reboot_required`, `ack_engine_required`, `helper_failed` | Validate a patch policy from the editor form and write it to the host. |
| `patching.public_address` | read | — | — | The public web and VPN addresses that servers outside the network join through. |
| `patching.public_address_save` | write | `url: str`, `vpn?: str`, `own_proxy?: bool` | `invalid_input` | Set the public addresses that servers outside the network join through; opens no port. |
| `patching.reboot_cancel` | write | `host_id: str` | `not_found`, `helper_failed` | Cancel the host's scheduled reboot. |
| `patching.reboot_now` | write | `host_id: str`, `confirm?: str`, `actor?: str`, `override?: str` | `not_found`, `confirm_mismatch`, `restarting`, `helper_failed`, `frozen` | Reboot the host now, after its name was typed to confirm. |
| `patching.reboot_schedule` | write | `host_id: str`, `at_raw: str`, `actor?: str`, `override?: str` | `not_found`, `invalid_input`, `schedule_failed`, `frozen` | Schedule a reboot inside the host's update window. |
| `patching.refresh` | write | `host_id: str` | `not_found`, `helper_failed` | Update the host's package lists and collect a fresh status snapshot. |
| `patching.remove_host` | write | `host_id: str`, `confirm?: str` | `not_found`, `invalid_input` | Stop managing a host (its history is kept). |
| `patching.repin` | write | `host_id: str` | `not_found`, `helper_failed` | Re-pin the opsdesk-remote script on the host. |
| `patching.rollout` | read | `mode?: str`, `reboot?: bool` | `invalid_input` | What Update all would do now, its running job, the next 14 days and the freeze periods. |
| `patching.run` | write | `host_id: str`, `mode?: str`, `digest?: str`, `engine_ack?: bool`, `actor?: str`, `override?: str` | `not_found`, `invalid_input`, `engine_ack_required`, `dryrun_changed`, `helper_failed`, `frozen` | Run the confirmed OS update on the host (the dry-run digest must still match). |
| `patching.runs_fleet` | read | `limit?: int` | — | The latest update runs across every managed host: when, what, result, how long, who. |
| `patching.self_start` | write | — | `already_managed`, `helper_failed` | The one command that lets OpsDesk manage the server it runs on, with its address and name. |
| `patching.snapshot_delete` | write | `host_id: str`, `snap_id: int`, `confirm?: str`, `actor?: str` | `not_found`, `invalid_input`, `helper_failed` | Delete a snapshot OpsDesk took before patching. |
| `patching.snapshot_options` | write | `host_id: str`, `snapshot_on: bool`, `vmstate: bool`, `soak_days?: str` | `not_found`, `invalid_input` | Set whether a snapshot is taken before patching, with RAM or not, and how long it is kept. |
| `patching.snapshot_rollback` | write | `host_id: str`, `snap_id: int`, `confirm?: str`, `actor?: str` | `not_found`, `invalid_input`, `helper_failed` | Roll the host back to a snapshot OpsDesk took before patching (the guest restarts). |
| `patching.stack_auto` | write | `host_id: str`, `path: str`, `auto: bool` | `not_found`, `stack_locked`, `helper_failed` | Switch one stack between updating automatically and not, and write the host's policy. |
| `patching.stacks_fleet` | read | — | — | Every Docker stack on every managed host: images, newer versions, auto-update choice, last run. |
| `patching.stacks_run` | write | `host_id: str`, `targets?: tuple[str, ...]`, `actor?: str`, `override?: str` | `not_found`, `invalid_input`, `helper_failed`, `frozen` | Update the host's Docker stacks that update automatically (or the chosen ones). |
| `patching.update_all` | write | `mode?: str`, `reboot?: bool`, `actor?: str`, `override?: str` | `batch_busy`, `invalid_input`, `frozen` | Update every managed host, one at a time, in the background. |
| `patching.update_all_cancel` | write | — | `not_running` | Ask a running update-all job to stop after the host it is working on. |
| `patching.update_all_main_now` | write | — | `not_running` | Skip the rest of the canary soak (and the update windows): run the main wave now. |
| `patching.wave_set` | write | `host_id: str`, `wave: str` | `not_found`, `invalid_input` | Put the host in the canary wave (updated first) or the main wave of Update all. |
| `proxmox.action` | write | `host_id: str`, `node: str`, `kind: str`, `vmid: int`, `action: str`, `params?: dict[str, Any]`, `confirm?: str`, `actor?: str` | `not_found`, `invalid_input`, `no_schema`, `helper_failed`, `locked`, `changed`, `risks_not_accepted`, `not_allowed`, `confirmation_mismatch`, `busy` | Move or remove a disk, template, migrate, snapshot note, cloud-init and guest firewall. |
| `proxmox.appliance_download` | write | `host_id: str`, `node: str`, `storage: str`, `template: str`, `actor?: str` | `not_found`, `invalid_input`, `busy`, `helper_failed` | Download a container template from the Proxmox appliance catalog. |
| `proxmox.appliances` | read | `host_id: str`, `node: str` | `not_found`, `invalid_input`, `helper_failed` | Container templates Proxmox can download from its appliance catalog. |
| `proxmox.backup` | write | `host_id: str`, `node: str`, `kind: str`, `vmid: int`, `storage: str`, `mode?: str`, `actor?: str` | `not_found`, `invalid_input`, `helper_failed` | Back up a Proxmox guest now (vzdump) to a backup storage. |
| `proxmox.backup_delete` | write | `host_id: str`, `node: str`, `storage: str`, `volid: str`, `actor?: str` | `not_found`, `invalid_input`, `busy`, `helper_failed` | Delete a backup volume from a Proxmox storage. |
| `proxmox.choices` | read | `host_id: str`, `node: str` | `not_found`, `invalid_input`, `no_schema`, `helper_failed` | What the settings forms offer as lists: bridges, storages, nodes, images and devices. |
| `proxmox.clone` | write | `host_id: str`, `node: str`, `kind: str`, `vmid: int`, `newid: int`, `name?: str`, `storage?: str`, `actor?: str` | `not_found`, `invalid_input`, `busy`, `helper_failed` | Clone an existing Proxmox guest to a new guest id. |
| `proxmox.config` | read | `host_id: str`, `node: str`, `kind: str`, `vmid: int` | `not_found`, `invalid_input`, `no_schema`, `helper_failed` | Every setting of a Proxmox guest, and what waits for a restart, without its secrets. |
| `proxmox.config_set` | write | `host_id: str`, `node: str`, `kind: str`, `vmid: int`, `digest: str`, `set?: dict[str, Any]`, `remove?: list[str]`, `accept?: list[str]`, `actor?: str` | `not_found`, `invalid_input`, `no_schema`, `helper_failed`, `locked`, `changed`, `risks_not_accepted`, `not_allowed` | Change or remove any setting of a Proxmox guest, checked against the host's schema. |
| `proxmox.content` | read | `host_id: str`, `node: str`, `storage: str`, `content: str` | `not_found`, `invalid_input`, `helper_failed` | Files in one Proxmox storage: backups, ISO images or container templates. |
| `proxmox.create_ct` | write | `host_id: str`, `node: str`, `vmid: int`, `hostname: str`, `ostemplate: str`, `storage: str`, `disk_gb: int`, `cores?: int`, `memory?: int`, `swap?: int`, `bridge?: str`, `vlan?: int`, `ip?: str`, `gw?: str`, `firewall?: bool`, `unprivileged?: bool`, `nesting?: bool`, `onboot?: bool`, `start?: bool`, `ssh_keys?: str`, `nameserver?: str`, `extra?: dict[str, Any]`, `accept?: list[str]`, `actor?: str` | `not_found`, `invalid_input`, `busy`, `helper_failed`, `locked`, `risks_not_accepted`, `no_schema` | Create a new LXC container on a Proxmox host. |
| `proxmox.create_vm` | write | `host_id: str`, `node: str`, `vmid: int`, `name: str`, `ostype: str`, `storage: str`, `disk_gb: int`, `cores?: int`, `memory?: int`, `cpu?: str`, `bridge?: str`, `vlan?: int`, `iso?: str`, `uefi?: bool`, `tpm?: bool`, `onboot?: bool`, `start?: bool`, `extra?: dict[str, Any]`, `accept?: list[str]`, `actor?: str` | `not_found`, `invalid_input`, `busy`, `helper_failed`, `locked`, `risks_not_accepted`, `no_schema` | Create a new virtual machine on a Proxmox host. |
| `proxmox.delete` | write | `host_id: str`, `node: str`, `kind: str`, `vmid: int`, `confirm: str`, `actor?: str`, `also_remove?: str` | `not_found`, `invalid_input`, `confirmation_mismatch`, `busy`, `helper_failed` | Delete a Proxmox guest after typing its name to confirm. |
| `proxmox.firewall` | read | `host_id: str`, `node: str`, `kind: str`, `vmid: int` | `not_found`, `invalid_input`, `no_schema`, `helper_failed` | A Proxmox guest's firewall: options, rules, aliases, IP sets and the last log lines. |
| `proxmox.guest` | read | `host_id: str`, `node: str`, `kind: str`, `vmid: int` | `not_found`, `invalid_input`, `helper_failed` | One Proxmox guest's configuration, disks, network, addresses and snapshots. |
| `proxmox.hosts` | read | — | — | Proxmox hosts OpsDesk has listed, with guest and running counts. |
| `proxmox.iso_download` | write | `host_id: str`, `node: str`, `storage: str`, `url: str`, `filename: str`, `actor?: str` | `not_found`, `invalid_input`, `busy`, `helper_failed` | Download an ISO image to a Proxmox storage from an https URL. |
| `proxmox.options` | read | `host_id: str`, `node: str` | `not_found`, `invalid_input`, `helper_failed` | Choices for creating Proxmox guests: ids, bridges, storages and templates. |
| `proxmox.power` | write | `host_id: str`, `node: str`, `kind: str`, `vmid: int`, `action: str`, `confirm?: str`, `actor?: str` | `not_found`, `invalid_input`, `helper_failed` | Start, shut down, reboot, stop, suspend, resume or reset a Proxmox guest. |
| `proxmox.resize` | write | `host_id: str`, `node: str`, `kind: str`, `vmid: int`, `disk: str`, `add_gb: int`, `actor?: str` | `not_found`, `invalid_input`, `helper_failed` | Grow a disk on a Proxmox guest by a number of GB. |
| `proxmox.restore` | write | `host_id: str`, `node: str`, `kind: str`, `vmid: int`, `volid: str`, `storage: str`, `name?: str`, `unique?: bool`, `overwrite?: bool`, `actor?: str` | `not_found`, `invalid_input`, `busy`, `helper_failed` | Restore a Proxmox guest from a backup. |
| `proxmox.rollback` | write | `host_id: str`, `node: str`, `kind: str`, `vmid: int`, `name: str`, `confirm?: str`, `actor?: str` | `not_found`, `invalid_input`, `helper_failed` | Roll a Proxmox guest back to a snapshot OpsDesk made (type the guest name). |
| `proxmox.schema` | read | `host_id: str`, `kind: str` | `not_found`, `invalid_input`, `no_schema`, `helper_failed` | The fields of the settings forms, from the Proxmox host's own API description. |
| `proxmox.set` | write | `host_id: str`, `node: str`, `kind: str`, `vmid: int`, `digest: str`, `set?: dict[str, Any]`, `actor?: str` | `not_found`, `invalid_input`, `helper_failed` | Change settings on a Proxmox guest (with its configuration digest). |
| `proxmox.snapshot` | write | `host_id: str`, `node: str`, `kind: str`, `vmid: int`, `note?: str`, `vmstate?: bool`, `actor?: str` | `not_found`, `invalid_input`, `helper_failed` | Take a snapshot of a Proxmox guest now (opsdesk-manual-<date>). |
| `proxmox.snapshot_delete` | write | `host_id: str`, `node: str`, `kind: str`, `vmid: int`, `name: str`, `confirm?: str`, `actor?: str` | `not_found`, `invalid_input`, `helper_failed` | Delete a snapshot OpsDesk made of a Proxmox guest. |
| `proxmox.stats` | read | `host_id: str` | `not_found`, `helper_failed` | Live resources of a Proxmox host: node, storage and every guest. |
| `proxmox.task_log` | read | `host_id: str`, `node: str`, `upid: str` | `not_found`, `invalid_input`, `helper_failed` | The log and state of one Proxmox task. |
| `proxmox.tasks` | read | `host_id: str`, `node: str`, `vmid?: int \| None` | `not_found`, `invalid_input`, `helper_failed` | The newest Proxmox tasks of one node, optionally for one guest. |
| `proxmox.view` | read | `host_id: str` | `not_found` | The Proxmox page data for one host, shaped from its last listing. |
| `registry.cleanup` | write | `cid: str`, `repo: str`, `keep: str` | `not_found`, `invalid_keep`, `cleanup_failed` | Delete a repository's old tags, keeping the newest N and latest. |
| `registry.conn` | read | `cid: str` | — | Read one registry connection's repositories, tags and totals (never its token). |
| `registry.connect` | write | `url?: str`, `username?: str`, `token?: str`, `kind?: str` | `invalid_input`, `connect_failed` | Test the registry credentials and save the connection. |
| `registry.connections` | read | — | — | List saved container registry connections without their tokens. |
| `registry.forget` | write | `cid: str` | `not_found` | Remove a registry connection from OpsDesk without changing the registry. |
| `registry.repo` | read | `cid: str`, `repo: str`, `keep?: str` | — | Read one repository's tags and, given a keep count, the cleanup preview. |
| `registry.repo_create` | write | `cid: str`, `name: str`, `description?: str`, `private?: bool` | `not_found`, `invalid_name`, `repo_failed` | Create a Docker Hub repository or remember a registry repository name. |
| `registry.repo_delete` | write | `cid: str`, `repo: str`, `confirm: str` | `not_found`, `confirmation_mismatch`, `delete_failed` | Delete a repository and every tag in it after typed confirmation. |
| `registry.repo_update` | write | `cid: str`, `repo: str`, `description?: str`, `private?: bool` | `not_found`, `update_failed` | Save a Docker Hub repository's description and privacy. |
| `registry.tag_delete` | write | `cid: str`, `repo: str`, `tag: str`, `force?: bool` | `not_found`, `invalid_tag`, `delete_failed` | Delete one tag from a repository (force deletes a shared image's tags). |
| `s3.bucket` | read | `cid: str`, `bucket: str`, `tab?: str`, `prefix?: str`, `token?: str`, `include_usage?: bool` | — | Read one S3 bucket's files, lifecycle rules or settings without any credentials. |
| `s3.bucket_create` | write | `cid: str`, `name: str`, `versioning?: bool`, `client_factory?: Any` | `not_found`, `invalid_bucket`, `s3_error` | Create a new S3 bucket on a saved connection. |
| `s3.bucket_delete` | write | `cid: str`, `bucket: str`, `confirm: str`, `client_factory?: Any` | `not_found`, `confirmation_mismatch`, `bucket_not_empty`, `s3_error` | Delete an empty S3 bucket after typed confirmation. |
| `s3.conn` | read | `cid: str` | — | Read one S3 connection's buckets and access keys (never the connection's secret key). |
| `s3.connect` | write | `link: str`, `access_key: str`, `secret_key: str`, `name?: str`, `region?: str`, `insecure?: bool`, `client_factory?: Any` | `invalid_link`, `missing_credentials`, `s3_error` | Test and save an S3 endpoint connection. |
| `s3.connections` | read | — | — | List saved S3 connections without their credentials. |
| `s3.folder_create` | write | `cid: str`, `bucket: str`, `prefix: str`, `name: str`, `client_factory?: Any` | `not_found`, `invalid_name`, `s3_error` | Create a zero-byte folder marker object inside an S3 bucket. |
| `s3.forget` | write | `cid: str` | `not_found` | Remove a saved S3 connection from OpsDesk without changing the remote endpoint. |
| `s3.key_create` | write | `cid: str`, `name: str`, `buckets: tuple[str, ...]`, `read_only?: bool`, `client_factory?: Any` | `not_found`, `invalid_input`, `s3_error` | Create a scoped S3 access key limited to the chosen buckets. |
| `s3.key_revoke` | write | `cid: str`, `access_key: str`, `confirm: str`, `client_factory?: Any` | `not_found`, `confirmation_mismatch`, `protected_key`, `s3_error` | Revoke an S3 access key after typed confirmation. |
| `s3.object_copy` | write | `cid: str`, `bucket: str`, `key: str`, `dest_key: str`, `dest_bucket?: str`, `move?: bool` | `not_found`, `missing_key`, `invalid_input`, `s3_error` | Copy one S3 object to another key or bucket. |
| `s3.object_delete` | write | `cid: str`, `bucket: str`, `key: str`, `client_factory?: Any` | `not_found`, `missing_key`, `s3_error` | Delete a single object from an S3 bucket. |
| `s3.object_meta` | read | `cid: str`, `bucket: str`, `key: str` | — | Read one S3 object's size, type, ETag, modification time and custom metadata. |
| `s3.object_move` | write | `cid: str`, `bucket: str`, `key: str`, `dest_key: str`, `dest_bucket?: str`, `move?: bool` | `not_found`, `missing_key`, `invalid_input`, `s3_error` | Move or rename one S3 object to another key or bucket. |
| `s3.prefix_delete` | write | `cid: str`, `bucket: str`, `prefix: str`, `confirm?: str` | `not_found`, `invalid_input`, `confirmation_mismatch`, `s3_error` | Delete every object under an S3 folder prefix after typed confirmation. |
| `s3.prefix_move` | write | `cid: str`, `bucket: str`, `prefix: str`, `dest_prefix: str`, `dest_bucket?: str` | `not_found`, `invalid_input`, `s3_error` | Copy or rename an S3 folder prefix to another prefix or bucket. |
| `s3.presign` | read | `cid: str`, `bucket: str`, `key: str`, `expires?: str` | — | Create a temporary signed download link for one S3 object. |
| `s3.rule_delete` | write | `cid: str`, `bucket: str`, `rule_id: str`, `client_factory?: Any` | `not_found`, `s3_error` | Delete a lifecycle rule from an S3 bucket. |
| `s3.rule_save` | write | `cid: str`, `bucket: str`, `rule_id?: str`, `prefix?: str`, `expire_days?: str`, `noncurrent_days?: str`, `abort_days?: str`, `client_factory?: Any` | `not_found`, `invalid_rule`, `s3_error` | Add or replace an S3 bucket lifecycle rule. |
| `s3.version_delete` | write | `cid: str`, `bucket: str`, `key: str`, `version_id: str`, `confirm?: str` | `not_found`, `missing_key`, `confirmation_mismatch`, `s3_error` | Delete one stored S3 object version after confirmation. |
| `s3.versioning_set` | write | `cid: str`, `bucket: str`, `enabled: bool`, `client_factory?: Any` | `not_found`, `s3_error` | Enable or suspend object versioning for an S3 bucket. |
| `s3.versions` | read | `cid: str`, `bucket: str`, `prefix?: str` | — | List stored object versions in an S3 bucket. |
| `security.access` | read | `host_id: str` | `not_found` | Read every way into one server, what changed, and which items were accepted. |
| `security.access_accept` | write | `host_id: str`, `ids?: tuple[str, ...]`, `all?: bool` | `not_found`, `invalid_input` | Say that new ways into a server are mine, so they stop showing as new. |
| `security.ai_apply` | write | `plan_id?: str`, `ticked?: list[int] \| None` | `not_found`, `action_failed`, `invalid_input` | Confirm and run ticked steps from one AI security plan, stopping at the first failure. |
| `security.ai_plan` | write | `host_id: str`, `finding_id?: str` | `not_found`, `invalid_input`, `not_ready` | Ask AI to make a validated Fix with AI plan for open findings on one server. |
| `security.ban` | write | `host_id: str`, `ip: str`, `hours?: int`, `reason?: str` | `not_found`, `invalid_input`, `refused`, `script_too_old`, `helper_failed` | Block one public address with CrowdSec on a server for a set number of hours. |
| `security.cancel_2fa` | write | — | `already_enabled` | Cancel an unconfirmed two-factor setup and drop its setup key. |
| `security.change_password` | write | `current_password: str`, `new_password: str`, `confirm_password: str`, `code?: str`, `revoke_apps?: bool` | `invalid_input`, `rate_limited`, `invalid_password`, `invalid_code` | Change the admin password and optionally revoke all connected app tokens. |
| `security.confirm` | write | `credential?: dict[str, Any] \| None`, `password?: str` | `unavailable`, `rate_limited`, `invalid_password`, `passkey_failed` | Confirm it is you (passkey or password), for this browser and the next 10 minutes. |
| `security.confirm_2fa` | write | `code: str` | `rate_limited`, `invalid_code` | Confirm two-factor enrolment with a code and return the recovery codes once. |
| `security.confirm_begin` | write | — | `unavailable` | Start confirming it is you with a passkey; no options when there is none here. |
| `security.crowdsec` | read | `host_id: str`, `fresh?: bool` | `not_found` | Read a server's live CrowdSec bans, alerts and totals (cached for a minute). |
| `security.cves` | read | `server?: str`, `state?: str`, `attacked?: bool`, `since?: int` | `invalid_input` | Read the stored outstanding CVEs and per-server totals for managed servers. |
| `security.disable_2fa` | write | `password: str`, `code?: str` | `rate_limited`, `invalid_password`, `invalid_code` | Turn off two-factor sign-in after checking the password and a two-factor code. |
| `security.end_all_sessions` | write | — | `sessions_unavailable` | Sign out every browser, including this one. |
| `security.fix` | write | `host_id: str`, `what: str`, `ack?: bool`, `suggested_by_ai?: bool` | `not_found`, `invalid_input`, `refused`, `not_confirmed`, `script_too_old`, `fix_failed`, `helper_failed`, `frozen`, `dryrun_changed` | Apply one of the security fixes, verify it, and keep or let it revert. |
| `security.fix_check` | read | `host_id: str`, `what: str` | `not_found`, `invalid_input` | Preview a safe security fix on one server without changing anything. |
| `security.fix_undo` | write | `host_id: str`, `what: str` | `not_found`, `invalid_input`, `script_too_old`, `fix_failed` | Undo one of the security fixes and put the server back as it was. |
| `security.hardening` | read | — | — | Report how the container is confined (privileges, capabilities, filesystem, key); facts only. |
| `security.ignore` | write | `host_id: str`, `finding: str` | `not_found`, `invalid_input` | Ignore one security finding: it stays listed but does not count or alert. |
| `security.lookup` | read | `host_id: str`, `ip: str` | `not_found`, `invalid_input` | Ask one server whether CrowdSec blocks an address, and by which list. |
| `security.new_recovery_codes` | write | `password: str`, `code?: str` | `not_enabled`, `rate_limited`, `invalid_password`, `invalid_code` | Replace the recovery codes after password and two-factor code, returning them once. |
| `security.overview` | read | — | — | Read every server's security check-up and CrowdSec summary, plus OpsDesk's own findings. |
| `security.passkey_add` | write | `name: str`, `credential: dict[str, Any]` | `unavailable`, `invalid_input`, `passkey_failed` | Save the passkey this browser made after security.passkey_begin. |
| `security.passkey_begin` | write | `password: str`, `code?: str` | `unavailable`, `limit_reached`, `rate_limited`, `invalid_password`, `invalid_code` | Start adding a passkey after checking the password (and two-factor code). |
| `security.passkey_remove` | write | `id: str`, `password: str`, `code?: str` | `rate_limited`, `invalid_password`, `invalid_code`, `not_found` | Remove a passkey after checking the password, and sign out every other browser. |
| `security.start_2fa` | write | `password: str` | `rate_limited`, `invalid_password`, `already_enabled` | Start two-factor enrolment and return the setup key and QR code once. |
| `security.unban` | write | `host_id: str`, `ip: str` | `not_found`, `invalid_input`, `refused`, `script_too_old`, `helper_failed` | Remove CrowdSec's block on one address on a server. |
| `security.unignore` | write | `host_id: str`, `finding: str` | `not_found`, `invalid_input` | Bring an ignored security finding back into the security counts. |
| `security.view` | read | — | — | Read two-factor state and signed-in browsers (never secrets). |
| `server.announce_move` | write | `endpoint?: str`, `public_key?: str`, `password?: str`, `code?: str` | `invalid_input`, `rate_limited`, `invalid_password`, `invalid_code` | Tell PCs with the app where the VPN server moves to; an empty address takes it back. |
| `server.cert_renew` | write | — | `helper_failed` | Run certificate renewal via the root helper. |
| `server.cert_settings_save` | write | `email?: str`, `token?: str`, `clear_token?: bool` | `helper_failed` | Save certificate renewal email and Cloudflare API token settings. |
| `server.cert_token_test` | read | — | `helper_failed` | Verify the stored Cloudflare API token with Cloudflare. |
| `server.dns_apply` | write | — | `helper_failed` | Point this server's /etc/resolv.conf at its own local DNS resolver (127.0.0.1). |
| `server.restart` | write | `ack?: bool` | `not_confirmed`, `helper_failed` | Restart the WireGuard service and verify the interface and peers come back. |
| `server.settings` | read | — | `helper_failed` | The WireGuard server's settings, or a proposal when this machine has no VPN yet. |
| `server.settings_save` | write | `host: str`, `port: str`, `mtu?: str`, `keepalive?: str`, `client_allowed_ips?: str` | `invalid_settings` | Change the server's public address, port, MTU, keepalive and full-tunnel traffic, live. |
| `server.setup` | write | `host: str`, `lan_interface: str`, `port?: str`, `subnet?: str` | `setup_failed` | Create this machine's VPN: keys, network, firewall rules and DNS, then start WireGuard. |
| `services.check` | write | `service_id: str` | `not_found` | Run one service check now and return its result. |
| `services.detail` | read | `service_id: str` | `not_found` | One check with its uptime over 24 hours to 90 days, each day, answer times and outages. |
| `services.dns_lookup` | read | `name: str`, `record?: str`, `server?: str` | `lookup_failed` | Ask this VPN's DNS, its upstreams and three public servers for one name, side by side. |
| `services.find_apps` | read | `host_id: str` | `not_found`, `not_supported`, `docker_failed` | Web pages that containers on one managed server offer and the Apps page does not have yet. |
| `services.pause` | write | `service_id: str`, `paused: bool` | `not_found` | Stop checking a service for now, or go on. |
| `services.remove` | write | `service_id: str` | `not_found` | Remove a service check. |
| `services.save` | write | `kind: str`, `address: str`, `service_id?: str`, `name?: str`, `port?: str`, `expected?: str`, `text?: str`, `insecure?: bool`, `record?: str`, `server?: str`, `answer?: str`, `link?: str`, `section?: str`, `icon?: str` | `not_found`, `invalid_service`, `helper_failed` | Add a check that runs every minute (website, port, ping or DNS name), or change one. |
| `services.try` | read | `kind: str`, `address: str`, `service_id?: str`, `name?: str`, `port?: str`, `expected?: str`, `text?: str`, `insecure?: bool`, `record?: str`, `server?: str`, `answer?: str`, `link?: str`, `section?: str`, `icon?: str` | `invalid_service`, `helper_failed` | Run a check once from the form's fields, without saving it. |
| `settings.certificate` | read | — | — | The certificate, its renewal settings (has_token, never the token) and its state. |
| `settings.scheme` | read | — | — | The signed-in person's colour scheme id (warm when none has been chosen). |
| `settings.set_scheme` | write | `scheme: str` | `invalid_scheme` | Save the signed-in person's colour scheme, accepting only a known scheme id. |
| `settings.summary` | read | — | — | Every Settings part with its one state (the index and the live `settings` record). |
| `sftp.browse` | read | `cid: str`, `path?: str` | `not_found`, `invalid_input`, `host_key_changed`, `sftp_error`, `two_factor_required`, `not_supported` | List one SFTP folder with file details and breadcrumbs. |
| `sftp.chmod` | write | `cid: str`, `path: str`, `mode: str` | `not_found`, `invalid_input`, `host_key_changed`, `sftp_error`, `two_factor_required`, `not_supported` | Change the Unix permissions of a file or folder on an SFTP server. |
| `sftp.connect` | write | `host?: str`, `port?: str`, `username?: str`, `auth?: str`, `password?: str`, `private_key?: str`, `passphrase?: str`, `root_path?: str`, `name?: str`, `fingerprint?: str`, `cid?: str` | `not_found`, `invalid_input`, `missing_credentials`, `host_key_changed`, `sftp_error` | Test and save an SFTP connection after confirming its host-key fingerprint. |
| `sftp.connection` | read | `cid: str` | `not_found`, `two_factor_required`, `not_supported` | Read one saved SFTP connection without its credentials. |
| `sftp.connections` | read | — | — | List saved SFTP connections without their credentials. |
| `sftp.copy` | write | `cid: str`, `path: str`, `dest_path: str` | `not_found`, `invalid_input`, `host_key_changed`, `sftp_error`, `two_factor_required`, `not_supported` | Copy a file or folder on an SFTP server. |
| `sftp.delete` | write | `cid: str`, `path: str`, `confirm?: str` | `not_found`, `invalid_input`, `confirmation_mismatch`, `host_key_changed`, `sftp_error`, `two_factor_required`, `not_supported` | Delete a file or folder on an SFTP server after typed confirmation. |
| `sftp.forget` | write | `cid: str` | `not_found` | Remove a saved SFTP connection from OpsDesk. |
| `sftp.mkdir` | write | `cid: str`, `path: str`, `name: str` | `not_found`, `invalid_input`, `host_key_changed`, `sftp_error`, `two_factor_required`, `not_supported` | Create a folder on an SFTP server. |
| `sftp.rename` | write | `cid: str`, `path: str`, `new_path: str` | `not_found`, `invalid_input`, `host_key_changed`, `sftp_error`, `two_factor_required`, `not_supported` | Rename or move a file or folder on an SFTP server. |
| `sftp.stat` | read | `cid: str`, `path: str` | `not_found`, `invalid_input`, `host_key_changed`, `sftp_error`, `two_factor_required`, `not_supported` | Read one SFTP file or folder's size, permissions and modification time. |
| `stream.events_since` | read | `cursor?: int \| None` | — | Read activity events newer than a cursor (a missing cursor only learns the newest id). |
| `stream.live_metrics` | read | `host_id: str` | `helper_failed` | Fetch and record one live metrics sample of a monitored host (null when the host is unknown). |
| `stream.sample` | read | — | `helper_failed` | Read one live sample: the client list and the raw WireGuard peer dump. |
| `terminal.close` | write | `id: str` | `not_found` | End a terminal session. |
| `terminal.open` | write | `host_id: str`, `cols?: int`, `rows?: int`, `guest?: int` | `two_factor_required`, `not_found`, `not_supported`, `terminal_failed` | Start a shell on a managed server over SSH, or a container console on a Proxmox host. |
| `terminal.resize` | write | `id: str`, `cols: int`, `rows: int` | `not_found` | Tell a terminal session its new size. |
| `terminal.targets` | read | — | — | Servers a terminal can be opened on (or why not) and this browser's open sessions. |
| `terminal.type` | write | `id: str`, `data: str` | `not_found`, `terminal_failed` | Send keystrokes to a terminal session. |
| `timeline.audit_job` | read | — | — | The AI audit as a job record: running or not, its steps so far and its report id. |
| `timeline.feed` | read | `kind?: str`, `device?: str`, `since_hours?: int`, `category?: str`, `search?: str`, `limit?: int` | — | Events, update runs and who did what, newest first; by category, device, age or text. |
| `timeline.run_log` | read | `run_id: int` | `not_found` | The saved output of one update run. |
| `transfers.dismiss` | write | `id: str` | `not_found`, `invalid_input`, `busy` | Remove a finished, failed or stopped transfer from the list. |
| `transfers.list` | read | — | — | Copies, moves and uploads that run on the server, with their progress; live as `job` events. |
| `transfers.retry` | write | `id: str` | `not_found`, `invalid_input`, `busy` | Try a failed or stopped transfer again, from where it stopped. |
| `transfers.stop` | write | `id: str` | `not_found`, `invalid_input`, `busy` | Stop a transfer: its unfinished file is removed, and a move keeps the original. |
| `updates.check` | write | — | — | Check the update source for a newer release now. |
| `updates.overview` | read | — | — | Read update source settings and the last release check. |
| `updates.save_settings` | write | `server_url?: str`, `repo?: str`, `include_prereleases?: bool`, `token?: str`, `token_clear?: bool`, `save_anyway?: bool` | `invalid_server_url`, `invalid_repo`, `source_unreachable` | Validate and save the update source (server URL, repository, token) after trying it. |
| `vault.backups` | read | `id: str` | — | List encrypted .kdbx backup revisions for a vault |
| `vault.create_slot` | write | `name: str`, `source?: str`, `s3_cid?: str`, `s3_bucket?: str`, `s3_key?: str`, `auto_lock_secs?: int` | `invalid_input`, `not_found` | Register a new local or S3-backed KeePass vault slot |
| `vault.delete` | write | `id: str`, `delete_file?: bool`, `confirm?: bool` | `invalid_id`, `confirm_required`, `not_found` | Remove a vault registration (and optionally its local .kdbx and backups) |
| `vault.list` | read | — | — | List registered zero-knowledge KeePass vaults (metadata only) |
| `web_interface.get` | read | — | — | Whether the web interface is on, what switching it off asks for, and how to get it back. |
| `web_interface.set` | write | `on: bool`, `password?: str`, `code?: str` | `invalid_input`, `rate_limited`, `invalid_password`, `invalid_code` | Switch the web interface on, or off after checking the password (and 2FA code). |
<!-- END CORE OPERATIONS -->
