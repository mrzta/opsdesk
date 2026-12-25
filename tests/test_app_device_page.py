"""Phase 5d: the complete device page (/app/devices/<id>/<tab>) and devices.detail."""

import json

from conftest import open_app


def _hdr(authed):
    return {"X-CSRF-Token": authed.get("/api/v1/session").get_json()["result"]["csrf"]}


def test_device_detail_health_and_activity_writes(tmp_path):
    with open_app(tmp_path, "dev5d1") as (am, _, _, authed):
        hdr = _hdr(authed)
        devs = authed.get("/api/v1/ops/devices.list").get_json()["result"]["devices"]
        here = next(d for d in devs if d["this_server"])
        vpn_only = next(d for d in devs if not d["managed"])

        # Managed device detail includes health (services, processes, alerts, disks)
        r = authed.get("/api/v1/ops/devices.detail", query_string={"id": here["id"]})
        assert r.status_code == 200
        res = r.get_json()["result"]
        assert res["device"]["id"] == here["id"] and res["time"]
        h = res["health"]
        assert h is not None
        assert {"sampled", "ok", "services", "processes", "alerts", "disks", "load", "mem"} <= set(h)

        # Chart data works for each metric and range
        c = authed.get(
            "/api/v1/ops/machines.chart",
            query_string={"host_id": here["host_id"], "metric": "cpu", "range_key": "24h"},
        ).get_json()
        assert c["ok"] is True and "points" in c["result"]["chart"]

        # VPN-only device has no health block; unknown device returns 404
        v = authed.get("/api/v1/ops/devices.detail", query_string={"id": vpn_only["id"]}).get_json()["result"]
        assert v["health"] is None
        assert authed.get("/api/v1/ops/devices.detail", query_string={"id": "no-such-dev"}).status_code == 404

        # Health tab write: snooze and resume through /api/v1
        assert (
            authed.post(
                "/api/v1/ops/machines.snooze",
                json={"host_id": here["host_id"], "minutes": "60", "reason": "check"},
                headers=hdr,
            ).status_code
            == 200
        )
        assert (
            authed.post(
                "/api/v1/ops/machines.snooze",
                json={"host_id": here["host_id"], "clear": True},
                headers=hdr,
            ).status_code
            == 200
        )

        # Activity tab read: timeline filtered by device id
        tl = authed.get("/api/v1/ops/timeline.feed", query_string={"device": here["id"]}).get_json()
        assert tl["ok"] is True and isinstance(tl["result"]["events"], list)

        # No private keys or secrets in any device detail read
        for dev in (here, vpn_only):
            body = json.dumps(
                authed.get("/api/v1/ops/devices.detail", query_string={"id": dev["id"]}).get_json()
            )
            assert "PrivateKey" not in body and "PresharedKey" not in body


def test_device_vpn_tab_detail_writes_and_no_secrets(tmp_path):
    with open_app(tmp_path, "dev5d2") as (am, _, _, authed):
        hdr = _hdr(authed)
        devs = authed.get("/api/v1/ops/devices.list").get_json()["result"]["devices"]
        vpn_dev = next(d for d in devs if d["vpn"])
        name = vpn_dev["vpn"]["name"]

        # VPN block shape
        res = authed.get("/api/v1/ops/devices.detail", query_string={"id": vpn_dev["id"]}).get_json()[
            "result"
        ]
        v = res["vpn"]
        assert v is not None and v["name"] == name
        assert {"ip", "enabled", "tunnel", "device_type", "expiry", "dns", "usage", "invite"} <= set(v)
        assert v["profile_available"] is True  # the QR code and .conf are offered

        # The display name is what lists show; the VPN name stays the key
        body = {"name": name, "display_name": "Kitchen tablet"}
        assert authed.post("/api/v1/ops/clients.rename", json=body, headers=hdr).status_code == 200
        listed = authed.get("/api/v1/ops/devices.list").get_json()["result"]["devices"]
        shown = next(d for d in listed if d["id"] == vpn_dev["id"])
        assert shown["name"] == "Kitchen tablet" and shown["vpn"]["name"] == name

        # Writes through /api/v1: details, usage cap, invite create & revoke
        assert (
            authed.post(
                "/api/v1/ops/clients.set_details",
                json={"name": name, "owner": "Alex", "note": "Work"},
                headers=hdr,
            ).status_code
            == 200
        )
        assert (
            authed.post(
                "/api/v1/ops/clients.set_usage_cap",
                json={"name": name, "cap_gib": "25"},
                headers=hdr,
            ).status_code
            == 200
        )
        inv = authed.post(
            "/api/v1/ops/invites.create", json={"name": name, "ttl": "24h"}, headers=hdr
        ).get_json()
        assert inv["ok"] is True and inv["result"]["token"]
        token = inv["result"]["token"]

        # Re-read shows saved details/cap and active invite, NEVER the invite token or private key
        after = authed.get("/api/v1/ops/devices.detail", query_string={"id": vpn_dev["id"]}).get_json()
        raw = json.dumps(after)
        assert token not in raw and "PrivateKey" not in raw and "token_hash" not in raw
        v2 = after["result"]["vpn"]
        assert v2["owner"] == "Alex" and v2["note"] == "Work" and v2["usage"]["cap_gib"] == "25"
        assert v2["invite"] is not None and v2["invite"]["active"] is True

        assert authed.post("/api/v1/ops/invites.revoke", json={"name": name}, headers=hdr).status_code == 200
        hist = authed.get(
            "/api/v1/ops/activity.client_history", query_string={"name": name, "range_key": "24h"}
        ).get_json()
        assert hist["ok"] is True and "points" in hist["result"]

        # A managed full-tunnel server already reaches the LAN: no LAN-access toggle is offered.
        am.helper.net["lan_access"] = True
        am.container.patching.store.add_remote_host(
            "phone-srv", "10.8.0.2", "root", "sha", "ed25519", "p-default"
        )
        phone_dev = next(d for d in devs if d["vpn"] and d["vpn"]["name"] == "phone")
        v3 = authed.get("/api/v1/ops/devices.detail", query_string={"id": phone_dev["id"]}).get_json()[
            "result"
        ]["vpn"]
        assert v3["managed"] is True and v3["lan_global"] is True and v3["can_set_lan"] is False


def test_device_shares_tab_detail_writes_and_no_secrets(tmp_path):
    import dataclasses

    with open_app(tmp_path, "dev5d4") as (am, _, _, authed):
        am.container.config = dataclasses.replace(am.container.config, backend="fake")
        am.container.patching.backend = "fake"
        am.container.patching.ensure_local()
        hdr = _hdr(authed)
        devs = authed.get("/api/v1/ops/devices.list").get_json()["result"]["devices"]
        here = next(d for d in devs if d["this_server"])

        res = authed.get("/api/v1/ops/devices.detail", query_string={"id": here["id"]}).get_json()["result"]
        sh = res["shares"]
        assert sh is not None and isinstance(sh["mounts"], list) and len(sh["hosts"]) >= 2

        # Browse and drive space reads
        br = authed.get(
            "/api/v1/ops/mounts.browse", query_string={"host": here["host_id"], "path": "/mnt"}
        ).get_json()
        assert br["ok"] is True and "dirs" in br["result"]["data"]
        dr = authed.get(
            "/api/v1/ops/mounts.drives", query_string={"host": here["host_id"], "path": "/"}
        ).get_json()
        assert dr["ok"] is True

        # Check an existing seeded mount through /api/v1
        assert sh["mounts"]
        mid = sh["mounts"][0]["id"]
        chk = authed.post("/api/v1/ops/mounts.check", json={"mount_id": mid}, headers=hdr)
        assert chk.status_code == 200
        det = authed.get("/api/v1/ops/mounts.detail", query_string={"mount_id": mid}).get_json()
        assert det["ok"] is True and det["result"]["mount"]["id"] == mid

        # Plan a new mount between two hosts through /api/v1
        other = next(h for h in sh["hosts"] if h["id"] != here["host_id"])
        plan = authed.post(
            "/api/v1/ops/mounts.plan",
            json={
                "mount_id": "m-deadbeef",
                "source_host_id": here["host_id"],
                "source_path": "/mnt/data/media",
                "dest_host_id": other["id"],
                "dest_path": "/mnt/test-share",
                "protocol": "nfs",
                "access": "ro",
                "permanent": "on",
                "boot_only_vpn": "on",
            },
            headers=hdr,
        ).get_json()
        assert plan["ok"] is True and plan["result"]["plan"]["mount"]["id"] == "m-deadbeef"

        # Verify no secrets in shares detail or mount detail
        raw = json.dumps(authed.get("/api/v1/ops/devices.detail", query_string={"id": here["id"]}).get_json())
        assert "smb_password" not in raw and "PrivateKey" not in raw
