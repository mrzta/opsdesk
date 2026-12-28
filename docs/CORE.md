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
| `app.set_exit` | write | `exit?: str` | `forbidden`, `not_found`, `helper_failed` | Let an exit-scoped app token choose its own device's exit node. |
| `app.status` | read | `newest_app?: bool` | — | Read health, device online state and exit nodes for the Windows and Android apps. |
| `app_tokens.create` | write | `name: str`, `password: str`, `expires_days?: int`, `code?: str`, `scope?: str`, `device?: str` | `invalid_input`, `rate_limited`, `invalid_password`, `invalid_code`, `limit_reached` | Create a read-only connected app token after password (and 2FA) check, returning it once. |
| `app_tokens.list` | read | — | — | List connected app tokens (metadata only, never hashes or tokens). |
| `app_tokens.revoke` | write | `id: str` | `not_found` | Revoke one connected app token by id. |
| `app_tokens.revoke_all` | write | — | `not_found` | Revoke every connected app token. |
| `backups.create` | read | — | `helper_failed` | Create and return a compressed backup archive of server configuration and state. |
| `backups.discard` | write | `backup_id: str` | `invalid_id` | Discard a staged uploaded backup without making any changes. |
| `backups.preview` | read | `backup_id: str` | `invalid_id`, `helper_failed` | Preview the contents and diff of a staged or automatic backup before restoring. |
| `backups.restore` | write | `backup_id: str`, `ack?: bool` | `invalid_id`, `not_confirmed`, `helper_failed` | Restore a staged or automatic backup, saving the current state first. |
| `backups.stage` | write | `data: bytes` | `empty_file`, `too_large`, `invalid_backup` | Validate and stage an uploaded backup archive for restore preview. |
| `client.report_error` | write | `where: str`, `message: str`, `stack?: str`, `version?: str`, `app?: str` | `invalid_input` | Write an error the interface ran into to the server's log (rate-limited, always ok). |
| `clients.add` | write | `name: str`, `profile: str`, `expiry?: str`, `at?: str`, `create_invite?: bool` | `invalid_name`, `invalid_profile`, `invalid_expiry`, `helper_failed` | Create a new WireGuard VPN client profile with optional expiry and invite link. |
| `clients.bulk` | write | `action: str`, `names: tuple[str, ...]`, `expiry?: str`, `at?: str`, `confirm?: str` | `invalid_action`, `empty_selection`, `invalid_expiry`, `confirmation_mismatch` | Run a bulk action (enable, disable, expiry, rewrite-dns, remove) across selected clients. |
| `clients.disable` | write | `name: str` | `invalid_name`, `own_device`, `helper_failed` | Disable a VPN client and revoke any active invite links; never the one that asks. |
| `clients.enable` | write | `name: str`, `expiry?: str`, `at?: str` | `invalid_name`, `expired`, `invalid_expiry`, `helper_failed` | Enable a disabled VPN client, updating expiry first if it expired. |
| `clients.export_csv` | read | `names?: tuple[str, ...]` | `helper_failed` | Export all or selected VPN clients to CSV text. |
| `clients.get_config` | read | `name: str`, `log_as?: str` | `invalid_name`, `not_found`, `own_key` | Read a client's WireGuard configuration text. |
| `clients.list` | read | `with_spark?: bool`, `now?: float \| None` | `helper_failed` | List all VPN clients with live status, metadata, traffic, and interface uptime. |
| `clients.pc_code` | write | `name: str`, `password: str`, `code?: str` | `invalid_input`, `rate_limited`, `invalid_password`, `invalid_code` | Make a one-time code that connects a Windows PC with the app, after password and 2FA. |
| `clients.remove` | write | `name: str`, `confirm: str` | `invalid_name`, `confirmation_mismatch`, `helper_failed` | Permanently remove a VPN client, its metadata, and its invite links. |
| `clients.rename` | write | `name: str`, `display_name?: str` | `invalid_name`, `not_found`, `helper_failed` | Set or clear a client's display name. |
| `clients.set_details` | write | `name: str`, `note?: str`, `owner?: str` | `invalid_name`, `not_found`, `helper_failed` | Save a client's note and owner metadata. |
| `clients.set_expiry` | write | `name: str`, `expiry?: str`, `at?: str` | `invalid_name`, `invalid_expiry` | Set or clear a client's automatic expiry timestamp. |
| `clients.set_lan_access` | write | `name: str`, `enabled: bool` | `invalid_name`, `not_split_client`, `lan_access_disabled`, `helper_failed` | Let one client reach this server's LAN, or stop it. |
| `clients.set_place` | write | `host: str`, `place?: str` | `invalid_host` | Name or clear the friendly label for a public connection endpoint host. |
| `clients.set_tunnel` | write | `name: str`, `tunnel: str` | `invalid_name`, `invalid_tunnel`, `not_found`, `helper_failed` | Record a client's tunnel type label (full or split). |
| `clients.set_type` | write | `name: str`, `device_type: str` | `invalid_name`, `invalid_type`, `not_found`, `helper_failed` | Set a client's device type metadata. |
| `clients.set_usage_cap` | write | `name: str`, `cap_gib?: str` | `invalid_name`, `not_found`, `invalid_cap`, `helper_failed` | Set or clear a client's optional monthly data usage cap. |
| `clients.sheet_live` | read | `name: str` | `invalid_name`, `not_found`, `unavailable` | Read one client's sheet-refresh payload: cached base data plus live up/down rates. |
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
| `domains.add` | write | `domain: str`, `token?: str`, `no_certificate?: bool`, `devices?: bool` | `helper_failed` | Add an internal domain after testing its Cloudflare key (or, without one, the saved keys). |
| `domains.certificate` | write | `domain: str` | `helper_failed` | Get or renew one domain's Let's Encrypt certificate (*.domain and domain). |
| `domains.certificate_files` | write | `domain: str` | `helper_failed` | A domain's certificate and private key as text, to use on another machine (logged). |
| `domains.list` | read | — | `helper_failed` | Internal domains with their names, Cloudflare key (has_key only) and certificate. |
| `domains.remove` | write | `domain: str` | `helper_failed` | Remove a further domain with its names, key and certificate. |
| `domains.set` | write | `domain: str`, `devices?: bool` | `helper_failed` | Choose whether device names answer in a further domain too. |
| `domains.set_key` | write | `domain: str`, `token?: str` | `helper_failed` | Replace a domain's Cloudflare key; it is kept only when it can change that domain. |
| `health.status` | read | — | — | Summarise whether the WireGuard interface is up, for the header health pill. |
| `invites.create` | write | `name: str`, `ttl?: str` | `invalid_name`, `not_found`, `helper_failed` | Create a one-time invite link for an existing VPN client. |
| `invites.get_config` | read | `token: str`, `granted_at?: int`, `log_as?: str` | `not_found`, `forbidden`, `helper_failed` | Fetch a client's WireGuard config for a granted invite session. |
| `invites.lookup` | read | `token: str` | `not_found` | Look up a public invite link's metadata and state without consuming it. |
| `invites.open` | write | `token: str`, `user_agent?: str` | `not_found` | Redeem an active one-time invite link, marking it used. |
| `invites.revoke` | write | `name: str` | `invalid_name` | Revoke a VPN client's active invite link if one exists. |
| `links.list` | read | — | `helper_failed` | Exit nodes, the LANs they carry, and which device uses which exit. |
| `links.provider_add` | write | `kind: str`, `place?: str`, `username?: str`, `password?: str`, `name?: str`, `file?: str` | `bad_file`, `invalid_input`, `provider_failed`, `helper_failed` | Add a public VPN provider as an exit node, with an account or with its WireGuard file. |
| `links.provider_places` | read | — | `provider_failed` | The places Private Internet Access offers, and whether an account is saved. |
| `links.provider_remove` | write | `name: str` | `helper_failed` | Remove an exit node; its devices go out through this server again. |
| `links.set_exit` | write | `device: str`, `node?: str`, `fallback?: bool \| None` | `not_found`, `is_server`, `helper_failed` | Send one device's internet out through an exit node, or (no node) through this server again. |
| `logs.list` | read | `app?: str`, `device?: str`, `level?: str`, `q?: str`, `before?: int`, `after?: int`, `limit?: int` | `invalid_input`, `forbidden` | Read the central log newest first with filters for app, device, level and text |
| `logs.send` | write | `app: str`, `lines: tuple[dict[str, Any], ...]`, `version?: str`, `device?: str` | `invalid_input`, `busy`, `forbidden` | Accept log lines from the Windows or Android app, with repeats safe to send again |
| `network.adopt_c2c` | write | `ack?: bool` | `not_confirmed`, `helper_failed` | Adopt a hand-made wg0.conf client-to-client rule into app management. |
| `network.apply` | write | `lan_access: bool`, `client_to_client: bool`, `lan_subnet?: str`, `split_clients?: tuple[str, ...]`, `exact?: bool` | `invalid_client`, `helper_failed` | Apply LAN access, client-to-client, LAN subnet, and split-client settings. |
| `network.summary` | read | — | — | The network record: VPN server, DNS and LAN access, each with its one state. |
| `network.test_host` | read | `host: str`, `port: str` | `test_failed` | Test TCP reachability to a LAN host and port from the VPN server. |
| `security.cancel_2fa` | write | — | `already_enabled` | Cancel an unconfirmed two-factor setup and drop its setup key. |
| `security.change_password` | write | `current_password: str`, `new_password: str`, `confirm_password: str`, `code?: str`, `revoke_apps?: bool` | `invalid_input`, `rate_limited`, `invalid_password`, `invalid_code` | Change the admin password and optionally revoke all connected app tokens. |
| `security.confirm` | write | `credential?: dict[str, Any] \| None`, `password?: str` | `unavailable`, `rate_limited`, `invalid_password`, `passkey_failed` | Confirm it is you (passkey or password), for this browser and the next 10 minutes. |
| `security.confirm_2fa` | write | `code: str` | `rate_limited`, `invalid_code` | Confirm two-factor enrolment with a code and return the recovery codes once. |
| `security.confirm_begin` | write | — | `unavailable` | Start confirming it is you with a passkey; no options when there is none here. |
| `security.disable_2fa` | write | `password: str`, `code?: str` | `rate_limited`, `invalid_password`, `invalid_code` | Turn off two-factor sign-in after checking the password and a two-factor code. |
| `security.end_all_sessions` | write | — | `sessions_unavailable` | Sign out every browser, including this one. |
| `security.new_recovery_codes` | write | `password: str`, `code?: str` | `not_enabled`, `rate_limited`, `invalid_password`, `invalid_code` | Replace the recovery codes after password and two-factor code, returning them once. |
| `security.passkey_add` | write | `name: str`, `credential: dict[str, Any]` | `unavailable`, `invalid_input`, `passkey_failed` | Save the passkey this browser made after security.passkey_begin. |
| `security.passkey_begin` | write | `password: str`, `code?: str` | `unavailable`, `limit_reached`, `rate_limited`, `invalid_password`, `invalid_code` | Start adding a passkey after checking the password (and two-factor code). |
| `security.passkey_remove` | write | `id: str`, `password: str`, `code?: str` | `rate_limited`, `invalid_password`, `invalid_code`, `not_found` | Remove a passkey after checking the password, and sign out every other browser. |
| `security.start_2fa` | write | `password: str` | `rate_limited`, `invalid_password`, `already_enabled` | Start two-factor enrolment and return the setup key and QR code once. |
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
| `updates.check` | write | — | — | Check the update source for a newer release now. |
| `updates.overview` | read | — | — | Read update source settings and the last release check. |
| `updates.save_settings` | write | `server_url?: str`, `repo?: str`, `include_prereleases?: bool`, `token?: str`, `token_clear?: bool`, `save_anyway?: bool` | `invalid_server_url`, `invalid_repo`, `source_unreachable` | Validate and save the update source (server URL, repository, token) after trying it. |
| `web_interface.get` | read | — | — | Whether the web interface is on, what switching it off asks for, and how to get it back. |
| `web_interface.set` | write | `on: bool`, `password?: str`, `code?: str` | `invalid_input`, `rate_limited`, `invalid_password`, `invalid_code` | Switch the web interface on, or off after checking the password (and 2FA code). |
<!-- END CORE OPERATIONS -->
