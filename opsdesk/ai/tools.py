"""Read-only estate tools for the AI audit (phase 1).

Every tool wraps something that already exists (helper commands, the stores, services and
insights). Nothing here writes or changes a machine. Results are compact dictionaries; the
audit runner redacts them, caps them at about 8 KB and sends them to the provider.
"""

import logging
from typing import Any

from opsdesk.connectfrom import endpoint_host, labels_for_hosts
from opsdesk.logging_setup import best_effort, degraded
from opsdesk.mounts_store import MountStore
from opsdesk.services.clientmeta import expiry_status
from opsdesk.services.mounts import MountsService

EMPTY_SCHEMA = {
    "type": "object",
    "properties": {},
    "required": [],
    "additionalProperties": False,
}

# Sorted by name: the tool list is part of the cached prompt prefix and must be byte-identical.
log = logging.getLogger(__name__)

TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "certificate",
        "description": "The HTTPS certificate in use, its issuer/expiry and ACME/Cloudflare setup status.",
        "input_schema": EMPTY_SCHEMA,
    },
    {
        "name": "clients",
        "description": (
            "VPN clients: enabled state, tunnel type, expiry, last seen, key age, DNS state and place."
        ),
        "input_schema": EMPTY_SCHEMA,
    },
    {
        "name": "dns_health",
        "description": "DNS for VPN clients, internal zone, per-client DNS bypass status and server DNS.",
        "input_schema": EMPTY_SCHEMA,
    },
    {
        "name": "insights",
        "description": "The Overview's existing 'Needs attention' findings and setup checklist.",
        "input_schema": EMPTY_SCHEMA,
    },
    {
        "name": "machines",
        "description": (
            "Managed hosts from monitoring: CPU, memory, disk now and 24 h, failed services, "
            "unreachable hosts."
        ),
        "input_schema": EMPTY_SCHEMA,
    },
    {
        "name": "mounts",
        "description": "Configured network mounts and facts about both ends (existence, drive, firewall).",
        "input_schema": EMPTY_SCHEMA,
    },
    {
        "name": "patching",
        "description": (
            "OS patch status per host: pending security updates, risk flags, reboot debt, "
            "container stacks with newer images."
        ),
        "input_schema": EMPTY_SCHEMA,
    },
    {
        "name": "security",
        "description": (
            "Security check-up: finding counts and bad/warn findings per server, CrowdSec summary "
            "and OpsDesk's own container checks. Read-only; changes nothing."
        ),
        "input_schema": EMPTY_SCHEMA,
    },
    {
        "name": "updates",
        "description": "OpsDesk VPN's own update status: installed version, running job, last result.",
        "input_schema": EMPTY_SCHEMA,
    },
    {
        "name": "vpn_status",
        "description": "WireGuard interface health and VPN page state (LAN, forwarding, firewall).",
        "input_schema": EMPTY_SCHEMA,
    },
]


def _msg(exc):
    return (str(getattr(exc, "message", "") or exc) or exc.__class__.__name__)[:300]


def _unavailable(exc):
    degraded(log, "AI audit tool data", exc)
    return {"unavailable": _msg(exc)}


def _trim(value, limit=240):
    text = str(value or "")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _pick(obj, keys):
    if not isinstance(obj, dict):
        return {}
    return {k: obj.get(k) for k in keys if k in obj}


class Toolbox:
    """Bound to one app container; all tools are read-only."""

    specs = TOOL_SPECS

    def __init__(self, container, now=None):
        self.c = container
        self.config = container.config
        self.now = int(now if now is not None else container.clock.time())
        self.helper = container.helper_client

    # ------------------------------------------------------------ helpers
    def _json(self, cmd, timeout=60):
        return self.helper.json(cmd, timeout=timeout)

    def _history(self):
        # Not at the top: that module needs the container, which loads this one.
        from opsdesk.core.stores import history_store

        return history_store(self.c)

    # ------------------------------------------------------------ tools
    def vpn_status(self):
        out = {}
        errors = []
        try:
            st = self._json("status")
            out["interface"] = _pick(
                st,
                (
                    "active",
                    "unit",
                    "interface",
                    "port",
                    "configured_port",
                    "peer_count",
                    "expected_peers",
                    "latest_handshake",
                    "since",
                    "Result",
                ),
            )
        except Exception as e:  # noqa: BLE001
            out["interface"] = _unavailable(e)
            errors.append(str(e))
        try:
            net = self._json("net-status")
            compact = _pick(
                net,
                (
                    "lan_access",
                    "lan_subnet",
                    "default_lan_subnet",
                    "client_to_client",
                    "c2c_source",
                    "c2c_in_wgconf",
                    "lan_dev",
                    "lan_ip",
                    "wg_subnet",
                    "iface",
                    "iptables",
                    "docker_user",
                    "fwd_chain",
                    "nat_chain",
                ),
            )
            splits = net.get("split_clients") or []
            compact["split_clients"] = [_pick(s, ("name", "has_lan", "allowed")) for s in splits[:50]]
            if len(splits) > 50:
                compact["split_clients_truncated"] = len(splits) - 50
            out["network"] = compact
        except Exception as e:  # noqa: BLE001
            out["network"] = _unavailable(e)
            errors.append(str(e))
        if len(errors) == 2:
            return {"unavailable": "; ".join(errors)[:300]}
        return out

    def clients(self):
        try:
            raw = self._json("list")
        except Exception as e:  # noqa: BLE001
            return _unavailable(e)
        if not isinstance(raw, list):
            return {"unavailable": "unexpected helper client list"}
        meta: dict[str, Any] = {}
        places: dict[str, str] = {}
        with best_effort(log, "AI audit tool data"):
            meta = self.c.clientmeta.load()
            places = self.c.clientmeta.load_places()
        last_seen: dict[str, int] = {}
        with best_effort(log, "AI audit tool data"):
            last_seen = self._history().last_seen()
        peers: dict[str, dict] = {}
        endpoints: list[str] = []
        with best_effort(log, "AI audit tool data"):
            snap = self.c.status.snapshot()
            peers = {p.get("pubkey", ""): p for p in snap.get("peers") or []}
            endpoints = [str(p.get("endpoint") or "") for p in peers.values()]
        labels = labels_for_hosts([endpoint_host(e) for e in endpoints if e and e != "(none)"])
        dns_by_name: dict[str, dict] = {}
        with best_effort(log, "AI audit tool data"):
            bypass = self._json("dns-bypass-status")
            for item in bypass.get("clients") or []:
                if isinstance(item, dict) and item.get("name"):
                    dns_by_name[item["name"]] = item
        rows = []
        for c in raw[:100]:
            if not isinstance(c, dict):
                continue
            name = c.get("name") or ""
            entry = meta.get(name) or {}
            peer = peers.get(c.get("pubkey") or "") or {}
            created = int(c.get("created") or entry.get("updated") or 0)
            hs = int(peer.get("handshake") or 0)
            seen = max(int(last_seen.get(name) or 0), hs)
            online = bool(
                c.get("enabled") and seen and self.now - seen < getattr(self.config, "online_secs", 180)
            )
            host = endpoint_host(str(peer.get("endpoint") or ""))
            place = places.get(host) or labels.get(host, "") if host else ""
            if place == "Network 1":
                place = "public network"
            exp = expiry_status(entry, self.now)
            dns = dns_by_name.get(name) or {}
            rows.append(
                {
                    "name": name,
                    "enabled": bool(c.get("enabled")),
                    "ip": c.get("ip") or "",
                    "ip6": c.get("ip6") or "",
                    "tunnel": entry.get("tunnel", ""),
                    "type": entry.get("type", ""),
                    "key_created": created,
                    "key_age_days": max(0, (self.now - created) // 86400) if created else 0,
                    "last_seen": seen,
                    "last_seen_days": max(0, (self.now - seen) // 86400) if seen else None,
                    "online": online,
                    "expiry": exp["state"],
                    "expiry_label": exp["label"],
                    "expires_at": exp["expires_at"],
                    "dns": [str(x) for x in (dns.get("dns") or [])][:6],
                    "dns_stale": bool(dns.get("stale")),
                    "dns_via_server": bool(dns.get("via_server")),
                    "dns_full_tunnel": bool(dns.get("full_tunnel")),
                    "place": _trim(place, 60),
                    "owner": _trim(entry.get("owner"), 120),
                    "note": _trim(entry.get("note"), 120),
                }
            )
        out: dict[str, Any] = {"clients": rows, "total": len(raw)}
        if len(raw) > 100:
            out["truncated"] = len(raw) - 100
        return out

    def dns_health(self):
        out: dict[str, Any] = {}
        unavailable = 0
        try:
            srv = self._json("dns-server-status")
            srv_out = _pick(
                srv,
                (
                    "installed",
                    "configured",
                    "running",
                    "answering",
                    "detail",
                    "vpn_ip",
                    "zone",
                    "upstreams",
                    "blocking",
                    "paused_until",
                    "nightly",
                    "lists_error",
                    "port53",
                    "ready",
                ),
            )
            stats = srv.get("stats") or {}
            srv_out["stats"] = {"today": stats.get("today"), "week": stats.get("week")}
            srv_out["blocked_count"] = srv.get("blocked_count")
            out["dns_server"] = srv_out
        except Exception as e:  # noqa: BLE001
            out["dns_server"] = _unavailable(e)
            unavailable += 1
        try:
            zs = self._json("zone-status")
            recs = zs.get("records") or []
            out["zone"] = {
                **_pick(zs, ("zone", "enabled", "ready", "vpn_ip")),
                "records_count": len(recs),
                "drift": {
                    "add": len((zs.get("drift") or {}).get("add") or []),
                    "remove": len((zs.get("drift") or {}).get("remove") or []),
                },
                "records": [_pick(r, ("domain", "kind", "answer", "source")) for r in recs[:30]],
            }
        except Exception as e:  # noqa: BLE001
            out["zone"] = _unavailable(e)
            unavailable += 1
        try:
            bp = self._json("dns-bypass-status")
            out["bypass"] = {
                **_pick(bp, ("dns1", "dns2", "dns_servers", "vpn_dns", "stale_count")),
                "clients_count": len(bp.get("clients") or []),
                "stale_clients": [_pick(s, ("name", "dns")) for s in (bp.get("stale_clients") or [])[:30]],
            }
        except Exception as e:  # noqa: BLE001
            out["bypass"] = _unavailable(e)
            unavailable += 1
        try:
            sd = self._json("server-dns-status")
            out["server_dns"] = _pick(
                sd, ("nameservers", "via_local", "dns_answering", "dns_detail", "symlink", "detail")
            )
        except Exception as e:  # noqa: BLE001
            out["server_dns"] = _unavailable(e)
            unavailable += 1
        if unavailable == 4:
            return {"unavailable": "all DNS status calls failed"}
        return out

    def certificate(self):
        try:
            cert = self._json("cert-status")
        except Exception as e:  # noqa: BLE001
            return _unavailable(e)
        out = _pick(
            cert,
            (
                "present",
                "ok",
                "subject",
                "issuer",
                "not_after",
                "not_after_epoch",
                "installed_epoch",
                "key_present",
                "token_configured",
                "token_error",
                "last_renew",
                "zone",
            ),
        )
        end = cert.get("not_after_epoch")
        if isinstance(end, (int, float)):
            out["days_left"] = int((int(end) - self.now) // 86400)
        return out

    def security(self):
        """Findings and CrowdSec summaries from the security check-up; never any write."""
        try:
            from opsdesk.core import security_center
            from opsdesk.core.context import OpContext

            data = security_center.overview_data(OpContext(container=self.c))
        except Exception as e:  # noqa: BLE001 - one tool must not break the audit
            return _unavailable(e)
        servers = []
        for s in data.get("servers") or []:
            findings = [
                {
                    "id": f.get("id"),
                    "tone": f.get("tone"),
                    "title": _trim(f.get("title"), 160),
                    "detail": _trim(f.get("detail"), 240),
                    "fix": f.get("fix") or "",
                    "ignored": bool(f.get("ignored")),
                }
                for f in s.get("findings") or []
                if f.get("tone") in ("bad", "warn") and not f.get("ignored")
            ][:16]
            cs = s.get("crowdsec")
            summary = None
            if isinstance(cs, dict):
                blocker = cs.get("blocker") if isinstance(cs.get("blocker"), dict) else {}
                summary = {
                    "running": cs.get("running"),
                    "own_bans": cs.get("own_bans"),
                    "community": cs.get("community"),
                    "blocker": _pick(blocker, ("name", "running", "stale")),
                }
            servers.append(
                {
                    "server": s.get("name"),
                    "host_id": s.get("host_id"),
                    "counts": s.get("counts"),
                    "findings": findings,
                    "crowdsec": summary,
                }
            )
        own = [
            _pick(f, ("id", "tone", "title", "detail"))
            for f in data.get("opsdesk") or []
            if f.get("tone") in ("bad", "warn") and not f.get("ignored")
        ][:12]
        return {"servers": servers, "opsdesk": own, "opsdesk_counts": data.get("opsdesk_counts")}

    def updates(self):
        try:
            svc = self.c.updates
            cfg = svc.load_settings()
            check = svc.current_view(cfg.get("last_check")) or {}
            return {
                "installed_version": self.c.config.version,
                "update_available": bool(check.get("update_available")),
                "latest": (check.get("latest") or {}).get("version", ""),
                "checked_at": check.get("checked_at") or 0,
                "error": check.get("error") or "",
                "update_command": "docker compose pull && docker compose up -d",
            }
        except Exception as e:  # noqa: BLE001
            return _unavailable(e)

    def machines(self):
        mon = self.c.monitoring
        try:
            hosts = mon.hosts()
        except Exception as e:  # noqa: BLE001
            return _unavailable(e)
        rows = []
        for h in hosts[:30]:
            latest = mon.store.latest(h["id"])
            payload = (latest or {}).get("payload") or {}
            series = []
            try:
                series = mon.store.series(h["id"], "24h", self.now)
            except Exception as e:  # noqa: BLE001
                degraded(log, "AI audit tool data", e)
                series = []

            def stat(key, rows=series):
                vals = [float(r[key]) for r in rows if r.get(key) is not None]
                if not vals:
                    return None
                return {"avg": round(sum(vals) / len(vals), 1), "max": round(max(vals), 1)}

            disk = payload.get("disk") or {}
            worst = disk.get("worst") or disk.get("root") or {}
            services = payload.get("services") or []
            failed = [s.get("name") for s in services if isinstance(s, dict) and s.get("state") == "failed"]
            ok = bool(latest and latest.get("ok", True))
            down_since = int((latest or {}).get("down_since") or 0)
            rows.append(
                {
                    "host": h.get("name") or h.get("id"),
                    "id": h.get("id"),
                    "kind": h.get("kind", ""),
                    "reachable": ok,
                    "error": _trim((latest or {}).get("error"), 200),
                    "last_good_age_secs": (
                        self.now - int(latest.get("last_good_ts") or 0)
                        if latest and latest.get("last_good_ts")
                        else None
                    ),
                    "down_for_secs": (
                        max(0, self.now - down_since) if latest and not ok and down_since else None
                    ),
                    "now": {
                        "cpu": payload.get("cpu"),
                        "mem_pct": (payload.get("mem") or {}).get("pct"),
                        "disk_pct": worst.get("pct"),
                        "disk_mount": worst.get("mount"),
                        "load1": (payload.get("load") or {}).get("one"),
                        "vcpus": (payload.get("host") or {}).get("vcpus"),
                    },
                    "last_24h": {
                        "cpu": stat("cpu"),
                        "mem": stat("mem"),
                        "disk": stat("disk"),
                        "load": stat("load"),
                    },
                    "failed_services": failed[:20],
                    "services_count": len(services),
                }
            )
        return {"hosts": rows, "total": len(hosts)}

    def patching(self):
        svc = self.c.patching
        try:
            svc.ensure_local()
            hosts = svc.store.hosts()
        except Exception as e:  # noqa: BLE001
            return _unavailable(e)
        rows = []
        for h in [x for x in hosts if x.get("transport") != "app"][:30]:
            snap = svc.latest(h["id"])
            payload = (snap or {}).get("payload") or {}
            if not payload and h.get("kind") == "local":
                try:
                    payload = self._json("patch-status")
                except Exception as e:  # noqa: BLE001
                    degraded(log, "AI audit tool data", e)
                    payload = {}
            try:
                ctx = svc.host_context(payload)
            except Exception as e:  # noqa: BLE001
                degraded(log, "AI audit tool data", e)
                ctx = {"packages": [], "debt": None}
            pend = payload.get("pending") or {}
            pkgs = []
            for p in (ctx.get("packages") or [])[:25]:
                pkgs.append(
                    {
                        "name": p.get("name"),
                        "current": p.get("current"),
                        "new": p.get("new"),
                        "security": bool(p.get("security")),
                    }
                )
            stacks = []
            raw_stacks = payload.get("stacks") or []
            if not raw_stacks and h.get("kind") == "local":
                try:
                    raw_stacks = (self._json("stacks-status") or {}).get("stacks") or []
                except Exception as e:  # noqa: BLE001
                    degraded(log, "AI audit tool data", e)
                    raw_stacks = []
            for s in raw_stacks[:20]:
                if not isinstance(s, dict):
                    continue
                images = s.get("images") or []
                newer = [i.get("name") for i in images if isinstance(i, dict) and i.get("update_available")]
                stacks.append(
                    {
                        "path": s.get("path"),
                        "protected": bool(s.get("protected")),
                        "mode": s.get("mode", ""),
                        "protection_reason": _trim(s.get("protection_reason"), 120),
                        "update_available": newer[:10],
                    }
                )
            rows.append(
                {
                    "host": h.get("name") or h.get("id"),
                    "id": h.get("id"),
                    "supported": bool(h.get("supported", 1)),
                    "reachable": bool(snap and snap.get("ok", True)) if snap is not None else bool(payload),
                    "error": _trim((snap or {}).get("error"), 200),
                    "checked_at": (snap or {}).get("ts"),
                    "pending": {
                        "total": int(pend.get("total") or 0),
                        "security": int(pend.get("security") or 0),
                        "packages": pkgs,
                    },
                    "reboot": _pick(payload.get("reboot") or {}, ("required", "since", "packages")),
                    "holds": (payload.get("holds") or [])[:15],
                    "handmade": bool((payload.get("handmade") or {}).get("present")),
                    "reboot_debt_days": (
                        ctx.get("debt", {}).get("days")
                        if isinstance(ctx.get("debt"), dict) and ctx["debt"].get("since")
                        else None
                    ),
                    "stacks": stacks,
                }
            )
        return {"hosts": rows, "total": len(hosts)}

    def mounts(self):
        store = None
        try:
            store = MountStore(self.config.history_db)
            svc = MountsService(
                store,
                self.c.helper_client,
                self.c.patching,
                self.config.state,
                backend=self.config.backend,
            )
            rows = store.list()[:30]
            hosts = {h["id"]: h for h in svc.hosts()}
        except Exception as e:  # noqa: BLE001
            return _unavailable(e)
        finally:
            if store is not None:
                store.close()
        out = []
        for m in rows:
            item = {
                **_pick(
                    m,
                    (
                        "id",
                        "name",
                        "protocol",
                        "access",
                        "permanent",
                        "boot_only_vpn",
                        "state",
                        "state_detail",
                        "created",
                        "checked_at",
                    ),
                ),
                "source": {
                    "host": (hosts.get(m.get("source_host_id")) or {}).get("name"),
                    "path": m.get("source_path"),
                },
                "dest": {
                    "host": (hosts.get(m.get("dest_host_id")) or {}).get("name"),
                    "path": m.get("dest_path"),
                },
            }
            for side, host_key, path_key in (
                ("source", "source_host_id", "source_path"),
                ("dest", "dest_host_id", "dest_path"),
            ):
                host = hosts.get(m.get(host_key))
                if host is None:
                    item[side]["error"] = "server is no longer managed"
                    continue
                try:
                    facts = svc.facts(host, m.get(path_key) or "/")
                    item[side].update(
                        {
                            "exists": bool(facts.get("exists")),
                            "empty": bool(facts.get("empty", True)),
                            "is_mountpoint": bool(facts.get("is_mountpoint")),
                            "drive": facts.get("drive", ""),
                            "owner": facts.get("owner", ""),
                            "firewall": facts.get("firewall"),
                        }
                    )
                except Exception as e:  # noqa: BLE001
                    degraded(log, "AI audit tool data", e)
                    item[side]["error"] = _msg(e)
            out.append(item)
        return {"mounts": out, "total": len(out)}

    def insights(self):
        try:
            from opsdesk.core.insights import insights_view

            view = insights_view(self.c)
            findings = [
                {
                    "id": f.get("id"),
                    "severity": f.get("severity"),
                    "title": f.get("title"),
                    "detail": f.get("detail"),
                    "action": f.get("action"),
                    "since": f.get("since"),
                }
                for f in view.get("findings") or []
            ]
            checklist = view.get("checklist") or {}
            return {
                "findings": findings,
                "checklist": {
                    "done": checklist.get("done"),
                    "total": checklist.get("total"),
                    "items": [
                        {"id": i.get("id"), "label": i.get("label"), "done": i.get("done")}
                        for i in checklist.get("items") or []
                    ],
                },
            }
        except Exception as e:  # noqa: BLE001
            return _unavailable(e)

    # ------------------------------------------------------------ dispatch
    def run(self, name, args=None):
        """Run one tool by name -> (ok, result_dict). Unknown/broken tools are failed results."""
        fn = getattr(self, name, None)
        spec = next((t for t in self.specs if t["name"] == name), None)
        if spec is None or fn is None:
            return False, {"error": "unknown tool: %s" % _trim(name, 60)}
        try:
            known = spec["input_schema"]["properties"]
            result = fn(**{k: v for k, v in (args or {}).items() if k in known})
            if not isinstance(result, dict):
                result = {"result": result}
            return True, result
        except Exception as e:  # noqa: BLE001 - one tool failure never stops the audit
            log.warning("AI audit tool %s failed: %s: %s", name, type(e).__name__, _msg(e))
            return False, {"error": _msg(e)}
