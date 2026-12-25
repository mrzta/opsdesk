"""In-memory Cloudflare for the fake backend and tests.

It replaces only the helper's `_cf_api`, so the real helper validation, paging, history and
undo code runs against it. Three zones belong to OWNER_KEY (one has more than 100 records),
a fourth read-only zone belongs to READONLY_KEY, and REFUSED_KEY answers 401.

Controls for tests and demos:
  fc.rate_limit_next(retry_after="30", path=None)   next matching call answers 429
  fc.refuse_next("message", status=400, path=None)  next matching call is refused
  fc.cut_next(path=None)                            next matching call raises reply_cut
  fc.always_error(token, status=401)                a saved key keeps failing
  fc.zone("demo.example") / fc.records("demo.example")  look at the in-memory state
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import urllib.parse
from typing import Any

OWNER_KEY = "cf-demo-owner-key-00000000000001"
READONLY_KEY = "cf-demo-readonly-key-000000000002"
REFUSED_KEY = "cf-demo-refused-key-0000000000003"

ZONE_IDS = {
    "demo.example": "1" * 32,
    "example.org": "2" * 32,
    "big.example": "3" * 32,
    "readonly.example": "4" * 32,
}


class FakeCloudflare:
    def __init__(self, helper: Any = None, path: str | None = None):
        self.helper = helper
        self.path = path
        self.zones: dict[str, dict[str, Any]] = {}
        self._next_id = 1
        self._queued: list[dict[str, Any]] = []
        self._always: dict[str, dict[str, Any]] = {}
        self.last_batch: dict[str, Any] | None = None
        if path and os.path.exists(path):
            try:
                with open(path) as f:
                    data = json.load(f)
                zones = data.get("zones")
                if isinstance(zones, dict):
                    self.zones = zones
                    self._next_id = int(data.get("next_id") or 1)
                    return
            except OSError, ValueError, TypeError:
                pass
        self._build()

    def _save(self) -> None:
        if not self.path:
            return
        try:
            folder = os.path.dirname(self.path)
            if folder:
                os.makedirs(folder, exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w") as f:
                json.dump({"zones": self.zones, "next_id": self._next_id}, f, indent=1)
            os.replace(tmp, self.path)
        except OSError:
            pass

    # ------------------------------------------------------------ controls
    def queue_error(self, status: int = 400, message: str = "Request refused", **kw: Any) -> None:
        self._queued.append({"status": status, "message": message, **kw})

    def rate_limit_next(self, retry_after: str | None = None, path: str | None = None) -> None:
        self.queue_error(429, "Too many requests", retry_after=retry_after, path=path)

    def refuse_next(
        self, message: str = "Request refused", status: int = 400, path: str | None = None
    ) -> None:
        self.queue_error(status, message, path=path)

    def cut_next(self, path: str | None = None) -> None:
        self._queued.append({"cut": True, "path": path})

    def always_error(self, token: str, status: int = 401, message: str = "Invalid API token") -> None:
        self._always[token] = {"status": status, "message": message}

    def clear_errors(self) -> None:
        self._queued.clear()
        self._always.clear()

    # ------------------------------------------------------------ state lookups
    def zone(self, name_or_id: str) -> dict[str, Any] | None:
        for zone in self.zones.values():
            if zone["id"] == name_or_id or zone["name"] == name_or_id:
                return zone
        return None

    def records(self, name_or_id: str) -> list[dict[str, Any]]:
        zone = self.zone(name_or_id)
        return copy.deepcopy(zone["records"]) if zone else []

    # ------------------------------------------------------------ setup
    def _new_id(self) -> str:
        raw = hashlib.sha256(("opsdesk-fake-cf-%d" % self._next_id).encode()).hexdigest()[:32]
        self._next_id += 1
        return raw

    def _add_zone(self, name: str, plan: str, permissions: list[str] | None) -> dict[str, Any]:
        zone: dict[str, Any] = {
            "id": ZONE_IDS[name],
            "name": name,
            "status": "active",
            "plan": {"name": plan},
            "type": "full",
            "records": [],
        }
        if permissions is not None:
            zone["permissions"] = list(permissions)
        self.zones[zone["id"]] = zone
        return zone

    def _add_record(
        self,
        zone: dict[str, Any],
        rtype: str,
        name: str,
        content: str,
        *,
        ttl: int = 300,
        proxied: bool = False,
        comment: str = "",
        priority: int | None = None,
        data: dict[str, Any] | None = None,
        tags: list[str] | None = None,
        settings: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "id": self._new_id(),
            "type": rtype,
            "name": name,
            "content": content,
            "ttl": ttl,
            "proxied": proxied,
            "proxiable": rtype in ("A", "AAAA", "CNAME"),
            "comment": comment,
            "priority": priority,
            "data": data,
            "modified_on": "2026-12-01T10:00:00Z",
            "tags": list(tags or []),
            "settings": dict(settings or {}),
        }
        zone["records"].append(rec)
        return rec

    def _build(self) -> None:
        edit = ["#dns_records:read", "#dns_records:edit"]
        read = ["#dns_records:read"]

        dev = self._add_zone("demo.example", "Free", edit)
        self._add_record(dev, "A", "demo.example", "203.0.113.10", ttl=1, proxied=True, comment="site")
        self._add_record(dev, "CNAME", "www.demo.example", "demo.example", ttl=1, proxied=True)
        self._add_record(
            dev,
            "A",
            "app.demo.example",
            "203.0.113.20",
            ttl=300,
            comment="keep me",
            tags=["prod"],
            settings={"flatten_cname": False},
        )
        self._add_record(dev, "MX", "demo.example", "mail.demo.example", ttl=300, priority=10)
        self._add_record(dev, "TXT", "demo.example", '"v=spf1 -all"', ttl=300)
        self._add_record(dev, "TXT", "_dmarc.demo.example", '"v=DMARC1; p=reject"', ttl=300)
        self._add_record(dev, "A", "opsdesk.demo.example", "198.51.100.5", ttl=300)
        self._add_record(dev, "A", "opsdesk.int.demo.example", "10.8.0.1", ttl=300)
        self._add_record(dev, "NS", "ns1.demo.example", "ns1.example.net", ttl=300)
        self._add_record(dev, "A", "*.demo.example", "203.0.113.30", ttl=300)
        self._add_record(dev, "HTTPS", "svc.demo.example", "1 .", ttl=300)

        org = self._add_zone("example.org", "Pro", edit)
        self._add_record(org, "A", "example.org", "198.51.100.10", ttl=1, proxied=True, comment="root")
        self._add_record(org, "A", "nas.example.org", "198.51.100.11", ttl=300)

        big = self._add_zone("big.example", "Free", edit)
        for i in range(125):
            self._add_record(
                big,
                "A",
                "host%03d.big.example" % i,
                "192.0.2.%d" % (i + 1),
                ttl=300,
                comment="row %d" % i if i == 0 else "",
            )

        ro = self._add_zone("readonly.example", "Free", read)
        self._add_record(ro, "A", "www.readonly.example", "203.0.113.40", ttl=300)

    # ------------------------------------------------------------ permissions
    def _visible_zones(self, token: str) -> list[dict[str, Any]] | None:
        if token == OWNER_KEY:
            return [self.zones[ZONE_IDS[n]] for n in ("demo.example", "example.org", "big.example")]
        if token == READONLY_KEY:
            return [self.zones[ZONE_IDS["readonly.example"]]]
        return None

    def _can_edit(self, zone: dict[str, Any]) -> bool:
        return "#dns_records:edit" in (zone.get("permissions") or [])

    def _public(self, rec: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": rec["id"],
            "type": rec["type"],
            "name": rec["name"],
            "content": rec["content"],
            "ttl": rec["ttl"],
            "proxied": rec["proxied"],
            "proxiable": rec["proxiable"],
            "comment": rec.get("comment"),
            "priority": rec.get("priority"),
            "data": rec.get("data"),
            "modified_on": rec.get("modified_on", ""),
        }

    def _fail(self, status: int, message: str, retry_after: str | None = None) -> tuple[int, dict[str, Any]]:
        reply: dict[str, Any] = {"success": False, "errors": [{"message": message}], "messages": []}
        if retry_after is not None:
            reply["_retry_after"] = str(retry_after)
        return status, reply

    def _ok(self, result: Any, info: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        reply: dict[str, Any] = {"success": True, "errors": [], "messages": [], "result": result}
        if info is not None:
            reply["result_info"] = info
        return 200, reply

    def _pop_error(self, path: str) -> dict[str, Any] | None:
        for i, row in enumerate(self._queued):
            match = row.get("path")
            if match is None or match in path:
                return self._queued.pop(i)
        return None

    def _page(self, items: list[Any], query: dict[str, list[str]]) -> tuple[list[Any], dict[str, Any]]:
        try:
            page = int((query.get("page") or ["1"])[0])
        except ValueError:
            page = 1
        page = max(1, page)
        try:
            per_page = int((query.get("per_page") or ["50"])[0])
        except ValueError:
            per_page = 50
        per_page = max(1, min(per_page, 100))
        total = len(items)
        total_pages = max(1, int(math.ceil(total / float(per_page))))
        start = (page - 1) * per_page
        chunk = items[start : start + per_page]
        return chunk, {
            "page": page,
            "per_page": per_page,
            "count": len(chunk),
            "total_count": total,
            "total_pages": total_pages,
        }

    # ------------------------------------------------------------ _cf_api replacement
    def api(
        self,
        token: str,
        method: str,
        path: str,
        body: Any = None,
        limit: int = 262144,
        text: bool = False,
    ) -> tuple[int, Any]:
        status, reply = self._api(token, method, path, body, limit, text)
        if self.path and method.upper() != "GET" and 200 <= status < 300:
            self._save()
        return status, reply

    def _api(
        self,
        token: str,
        method: str,
        path: str,
        body: Any = None,
        limit: int = 262144,
        text: bool = False,
    ) -> tuple[int, Any]:
        err = self._pop_error(path)
        if err:
            if err.get("cut"):
                raise self._cut_error()
            return self._fail(err.get("status", 400), err.get("message", "Refused"), err.get("retry_after"))
        if token in self._always:
            row = self._always[token]
            return self._fail(row["status"], row["message"])
        visible = self._visible_zones(token)
        if visible is None:
            return self._fail(401, "Invalid API token")

        parsed = urllib.parse.urlsplit(path)
        parts = [p for p in parsed.path.split("/") if p]
        query = urllib.parse.parse_qs(parsed.query)
        method = method.upper()

        if parts == ["zones"] and method == "GET":
            wanted = (query.get("name") or [""])[0].lower().rstrip(".")
            rows = [self._zone_public(z) for z in visible if not wanted or z["name"] == wanted]
            rows.sort(key=lambda z: z["name"])
            chunk, info = self._page(rows, query)
            return self._ok(chunk, info)

        if len(parts) >= 2 and parts[0] == "zones":
            zid = parts[1]
            zone = self.zones.get(zid)
            if zone is None or zone not in visible:
                return self._fail(403, "Authentication error")
            if len(parts) == 2 and method == "GET":
                return self._ok(self._zone_public(zone))
            if len(parts) == 3 and parts[2] == "dns_records" and method == "GET":
                rows = [self._public(r) for r in zone["records"]]
                chunk, info = self._page(rows, query)
                return self._ok(chunk, info)
            if len(parts) == 3 and parts[2] == "dns_records" and method == "POST":
                if not self._can_edit(zone):
                    return self._fail(403, "Authentication error")
                rec = self._new_record(body or {})
                zone["records"].append(rec)
                return self._ok(self._public(rec))
            if len(parts) == 4 and parts[2] == "dns_records" and parts[3] == "batch" and method == "POST":
                if not self._can_edit(zone):
                    return self._fail(403, "Authentication error")
                return self._batch(zone, body or {})
            if len(parts) == 4 and parts[2] == "dns_records" and parts[3] == "export" and method == "GET":
                lines = ["; OpsDesk fake zone export for %s\n" % zone["name"]]
                for rec in zone["records"]:
                    lines.append(
                        "%s\t%d\tIN\t%s\t%s\n" % (rec["name"], rec["ttl"], rec["type"], rec["content"])
                    )
                text_out = "".join(lines)
                if text:
                    return 200, text_out
                return self._ok(text_out)
            if len(parts) == 4 and parts[2] == "dns_records":
                rid = parts[3]
                found = next((r for r in zone["records"] if r["id"] == rid), None)
                if found is None:
                    return self._fail(404, "Record not found")
                if method == "DELETE":
                    if not self._can_edit(zone):
                        return self._fail(403, "Authentication error")
                    zone["records"].remove(found)
                    return self._ok({"id": rid})
                if method in ("PATCH", "PUT"):
                    if not self._can_edit(zone):
                        return self._fail(403, "Authentication error")
                    patch = {k: v for k, v in (body or {}).items() if k != "id"}
                    found.update(patch)
                    return self._ok(self._public(found))
        return self._fail(404, "Not found")

    def _cut_error(self) -> Exception:
        cls = getattr(self.helper, "_CFError", None) if self.helper is not None else None
        if cls is not None:
            return cls("reply_cut", "Cloudflare's reply was cut off (over 262144 bytes).")
        return OSError("Cloudflare's reply was cut off")

    def _zone_public(self, zone: dict[str, Any]) -> dict[str, Any]:
        out = {
            "id": zone["id"],
            "name": zone["name"],
            "status": zone.get("status", "active"),
            "plan": copy.deepcopy(zone.get("plan") or {}),
            "type": zone.get("type", "full"),
            "name_servers": ["ns1.example.net", "ns2.example.net"],
        }
        if "permissions" in zone:
            out["permissions"] = list(zone["permissions"])
        return out

    def _new_record(self, body: dict[str, Any]) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "id": self._new_id(),
            "type": str(body.get("type") or "A").upper(),
            "name": str(body.get("name") or ""),
            "content": str(body.get("content") or ""),
            "ttl": int(body.get("ttl") or 1),
            "proxied": bool(body.get("proxied", False)),
            "proxiable": str(body.get("type") or "").upper() in ("A", "AAAA", "CNAME"),
            "comment": body.get("comment", ""),
            "priority": body.get("priority"),
            "data": copy.deepcopy(body.get("data")),
            "modified_on": "2026-12-22T10:00:00Z",
            "tags": list(body.get("tags") or []),
            "settings": copy.deepcopy(body.get("settings") or {}),
        }
        return rec

    def _batch(self, zone: dict[str, Any], body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        self.last_batch = copy.deepcopy(body)
        records = copy.deepcopy(zone["records"])
        by_id = {r["id"]: r for r in records}
        deleted, patched, posted = [], [], []
        for item in body.get("deletes") or []:
            rid = item.get("id") if isinstance(item, dict) else str(item)
            if rid not in by_id:
                return self._fail(400, "Record %s not found" % rid)
            deleted.append(self._public(by_id.pop(rid)))
            records = [r for r in records if r["id"] != rid]
        for item in body.get("patches") or []:
            if not isinstance(item, dict):
                return self._fail(400, "Bad patch")
            rid = item.get("id")
            if rid not in by_id:
                return self._fail(400, "Record %s not found" % rid)
            patch = {k: v for k, v in item.items() if k != "id"}
            if "data" in patch:
                patch["data"] = copy.deepcopy(patch["data"])
            by_id[rid].update(patch)
            by_id[rid]["modified_on"] = "2026-12-22T10:05:00Z"
            patched.append(self._public(by_id[rid]))
        for item in body.get("posts") or []:
            rec = self._new_record(item or {})
            records.append(rec)
            by_id[rec["id"]] = rec
            posted.append(self._public(rec))
        zone["records"] = records
        return self._ok({"deleted": deleted, "patched": patched, "posted": posted})
