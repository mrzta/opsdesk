# Android function inventory

This is a person's-use inventory, not a generated operation dump. The website uses 313 operations;
`frontend/desktop/page.tsx` renders shared `frontend/src` views, while desktop-native screens cover
their own pages. The brief states that 312 of the 313 operations are present in the packed app;
one website operation is not positively checked and remains "not checked" here rather than guessed.

## Home and live status

| What a person can do | Operations | Phone route |
|---|---|---|
| See server health, attention, devices and live traffic | `health.status`, `attention.list`, `devices.list`, `stream.*` | Bottom **Home** |
| Open a device, alert or service card | `devices.detail`, `alert_page.*`, `services.detail` | Home card, then the linked detail |
| Dismiss/restore an item | `insights.dismiss`, `insights.restore`, `attention.*` | Home item > Dismiss / restore |
| Ask for an explanation | `explain.start/view`, `explain.*` | Alert/finding card > Explain |
| Run a morning/daily summary | `morning.send`, `daily.*` | Home summary or refresh control |
| Open Home map and manage map labels | `home.*` | Bottom **Devices** > map |

## VPN and exit nodes

| What a person can do | Operations | Phone route |
|---|---|---|
| Open, restart or stop this server's VPN | `server.restart`, `network.*`, `server.settings*` | More > VPN server |
| View server, LAN, exit and DNS status | `network.summary`, `links.list/node_facts`, `dns.*` | VPN > Server / LAN / Exit / DNS tabs |
| Choose or inspect an exit node | `links.set_exit/list/node_facts/set_node` | VPN > Exit nodes > row |
| Enable/disable LAN or split access | `clients.set_lan_access`, `clients.set_tunnel`, `network.apply` | VPN or Device VPN settings |
| Use DNS, internal names and allow/block lists | `dns.*`, `server.dns_apply` | VPN > DNS; name controls in Domains |
| Set public address and port | `server.settings*`, `patching.public_address*` | VPN > Server |

## Devices and invitations

| What a person can do | Operations | Phone route |
|---|---|---|
| List, search, open and rename devices | `devices.*`, `clients.list/rename/set_details` | Bottom **Devices** |
| Add a phone, PC or server profile | `clients.add/bulk/pc_code`, `invites.*` | Devices > plus |
| Take over or remove a device | `clients.*`, `devices.*` | Device detail > actions |
| Set traffic, expiry, usage, place or type | `clients.set_*`, `clients.disable/enable` | Device > tabs/actions |
| Export the device list | `clients.export_csv` | Devices > Export |
| Share a profile or invite | `clients.get_config`, `invites.create/get_config` | Add/device > QR/profile/link |

## Docker and stacks

| What a person can do | Operations | Phone route |
|---|---|---|
| See servers, containers and health | `docker.servers/containers/logs`, `container_registry.*` | More > Docker |
| Start, stop or act on a container | `docker.act/stack_*` | Docker tab > container actions |
| Create/edit/remove stacks | `docker.stack*`, `stacks.*` | Docker > Stacks > stack actions |
| Configure container registries | `registry.*`, `container_registry.*` | Docker > Registries |
| Inspect or test an app service | `services.*` | Docker/App detail > service actions |

## Updates and server patching

| What a person can do | Operations | Phone route |
|---|---|---|
| See updates, CVEs and history | `updates.*`, `patching.overview/runs_fleet`, `security.cves` | Bottom **Updates** |
| Refresh and adopt updates | `patching.refresh/adopt/run/discover` | Updates > server/action |
| Update now or cancel/update all | `patching.update_all*`, `patching.reboot*` | Updates > actions |
| Change schedule, policies or freeze | `patching.schedule` family and `patching.*policy*` | Updates > Schedule/Policies |
| Disk clean and drive setup | `patching.disk_*`, `patching.drives_setup` | Server update actions |
| Review update explanations | `explain.*`, `update_advice.*` | Finding/advisory card |

## Security and sign-in

| What a person can do | Operations | Phone route |
|---|---|---|
| Run security overview, hardening and fixes | `security.overview/hardening/fix*`, `security.access*` | More > Security |
| Ban/unban/ignore findings | `security.ban/unban/ignore/unignore/lookup` | Security detail/action |
| Change password and recovery codes | `security.change_password/new_recovery_codes` | Settings > Security or Sign-in |
| Set up, confirm or disable 2FA | `security.start_2fa/confirm* /cancel_2fa/disable_2fa` | Security > Two-factor |
| Add/remove passkeys and end sessions | `passkeys.*`, `security.passkey_*`, `security.end_all_sessions` | Security > Sign-in methods |
| Create/manage app tokens | `app_tokens.*` | Settings > Security > App tokens |
| Allow or revoke managing on a server | `access.*`, `agent.*` | Security/managed server actions |

## Files and transfers

| What a person can do | Operations | Phone route |
|---|---|---|
| Browse, search, create, rename or delete | `files.*`, `local.*` | More > Files |
| Upload, transfer or cancel a transfer | `uploads.*`, `files.upload_*`, `files.paste/transfer`, `transfers.*` | Files > picker/action; transfer tray |
| Browse S3 and manage objects | `s3.*` | Files > S3 |
| Browse SFTP and change files | `sftp.*` | Files > SFTP |
| Mount/share or move files | `mounts.*`, `files_transfer.*` | Files/Shares/Server settings |

## Password vault

| What a person can do | Operations | Phone route |
|---|---|---|
| Create/unlock slots and list entries | `vault.*` | More > Passwords |
| Add, edit, copy, delete or restore secrets | `vault.*` | Passwords > entry/actions |
| Back up or browse vault history | `vault.backups/list` | Passwords > Vault backup/history |

## Activity and Alerts

| What a person can do | Operations | Phone route |
|---|---|---|
| Read feed/history/audit/job logs | `timeline.*`, `activity.*`, `jobs.list` | More > Activity |
| Open and act on an alert | `alerts.*`, `alert_page.*` | Alert card or Activity > item |
| Configure alert integrations | `alerts.save/push_*`, settings integrations | Settings > Alerts/Integrations |

## Ask OpsDesk

| What a person can do | Operations | Phone route |
|---|---|---|
| Start/view/remove Ask conversations | `ask.start/view/remove/fix/stop` | More > Activity > Ask |
| Run AI audit/report/settings | `ai.*`, `ask.*`, `explain.*` | Ask/Security AI controls |

## Managed machines and Proxmox

| What a person can do | Operations | Phone route |
|---|---|---|
| List, chart and ack managed hosts | `machines.*`, `health.status` | Devices/detail or Updates |
| Enrol/start/manage servers | `patching.enrol*`, `patching.join_*`, `patching.remove_host` | Devices > Add server |
| Reboot, lock, shut down or run jobs | `agent.*`, `patching.reboot*`, `actions.*` | Machine detail > actions |
| Manage Proxmox hosts, guests and snapshots | `proxmox.*` | Devices > Proxmox |
| Configure shares and mount sources | `mounts.*`, `machine/shares` screens | Device > Shares |

## Domains and DNS

| What a person can do | Operations | Phone route |
|---|---|---|
| Add/remove domains, keys and certificates | `domains.*`, `cloudflare.*` | VPN/Domains or Settings |
| Add/edit/delete DNS records | `dns.zone_*`, `cloudflare.*` | VPN > Domains |
| Turn internal names on/off and reconcile | `dns.zone_enable/disable/reconcile` | VPN > Domains |
| Apply DNS and blocking settings | `dns.*`, `server.dns_apply` | VPN > DNS |

## Settings and app

| What a person can do | Operations | Phone route |
|---|---|---|
| Change scheme, alerts, healing and retention | `settings.*`, `healing.*`, `machines.save_retention` | More > Settings tabs |
| Change certificate, integrations and web interface | `settings.certificate`, `cloudflare.*`, `web_interface.*` | Settings > tabs |
| Change app/update and backup settings | `updates.save_settings`, `backups.*`, `machines.save_*` | Settings/Updates |
| Open and change This phone | native `PhoneExit`, `Vpn`, `PhoneSetupDialog` | **VPN**, and Settings > This phone |
| Sign out/change server/about | native session and server controls | Settings > This phone |

## Android-only phone controls

| What a person can do | Operations | Phone route |
|---|---|---|
| Connect/disconnect/restore/import/remove VPN | native `Vpn` APIs; device/server operations for setup | **VPN**, the first page |
| Choose exit node, with confirmations | `links.list/set_exit` plus native config replacement | VPN > Going out through |
| Protect DNS/kill switch/leak check | native Android VPN APIs | VPN > Protection and settings |
| Keep Android Auto outside the VPN | native `CarRule`, `Vpn` | Settings > This phone > Android Auto |
| Request notification permission | Android system permission | Settings > This phone > Notifications |
| Check/install app update | Android package/release APIs | Settings > This phone, or More > version |
| Toggle from widget/tile/shortcut | native `Vpn`, `PhoneExit`, `Shortcuts` | Home widget, Quick Settings, app icon |
