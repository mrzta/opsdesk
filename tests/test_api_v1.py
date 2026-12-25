"""/api/v1 (core operations over HTTP), devices and the /app shell."""

import json
from pathlib import Path

from conftest import op, open_app


def test_api_v1_reads_writes_and_refusals(tmp_path, monkeypatch):
    with open_app(tmp_path, "api") as (am, _, client, authed):
        assert client.get("/api/v1/session").status_code == 401  # login gate
        s = authed.get("/api/v1/session").get_json()["result"]
        assert s["csrf"] and s["api_version"] == 1

        ops = {o["id"]: o for o in authed.get("/api/v1").get_json()["result"]["operations"]}
        assert "health.status" in ops and "clients.list" in ops
        # inputs a client must not choose, and file outputs, are not exposed
        assert "patching.join_peer" not in ops and "invites.open" not in ops and "backups.create" not in ops
        assert authed.get("/api/v1/ops/patching.join_peer").status_code == 404

        r = authed.get("/api/v1/ops/health.status")
        assert r.status_code == 200 and r.get_json()["ok"] is True
        assert authed.get("/api/v1/ops/no.such").status_code == 404

        # Outstanding CVEs: no stored result says not checked yet; never shown as fine
        notyet = authed.get("/api/v1/ops/security.cves").get_json()["result"]
        assert notyet["ready"] is False and notyet["items"] == []
        bad_state = authed.get("/api/v1/ops/security.cves?state=bogus")
        assert bad_state.status_code == 400 and bad_state.get_json()["error"]["code"] == "invalid_input"

        write = next(o["id"] for o in ops.values() if o["mode"] == "write")
        assert authed.get(f"/api/v1/ops/{write}").status_code == 405
        assert authed.post(f"/api/v1/ops/{write}", json={}).status_code == 400  # no CSRF token

        hdr = {"X-CSRF-Token": s["csrf"]}
        bad = authed.post("/api/v1/ops/clients.list", json={"nope": 1}, headers=hdr)
        assert bad.status_code == 400 and bad.get_json()["error"]["code"] == "invalid_input"
        ok = authed.post("/api/v1/ops/clients.list", json={}, headers=hdr)
        assert ok.status_code == 200 and ok.get_json()["ok"] is True

        # Zero-knowledge Vault: auth/CSRF, KDBX magic bytes, If-Match 409, rolling backups
        created = authed.post(
            "/api/v1/ops/vault.create_slot", json={"name": "Test Vault", "source": "local"}, headers=hdr
        )
        assert created.status_code == 200
        vid = created.get_json()["result"]["vault"]["id"]
        assert client.get(f"/api/v1/files/vault/{vid}").status_code == 401
        empty = authed.get(f"/api/v1/files/vault/{vid}")
        assert empty.status_code == 204 and empty.headers["ETag"] == '"none"'
        assert authed.put(f"/api/v1/files/vault/{vid}", data=b"\x03\xd9\xa2\x9a1234").status_code == 400
        bad_magic = authed.put(f"/api/v1/files/vault/{vid}", data=b"not-a-kdbx", headers=hdr)
        assert bad_magic.status_code == 400 and bad_magic.get_json()["error"]["code"] == "invalid_kdbx"
        blob1 = b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5v1"
        saved1 = authed.put(f"/api/v1/files/vault/{vid}", data=blob1, headers={**hdr, "If-None-Match": "*"})
        assert saved1.status_code == 200
        # First-save race: a second If-None-Match: * must fail with 409 instead of overwriting.
        dup_create = authed.put(
            f"/api/v1/files/vault/{vid}", data=blob1 + b"x", headers={**hdr, "If-None-Match": "*"}
        )
        assert dup_create.status_code == 409
        etag1 = saved1.get_json()["result"]["etag"]
        got = authed.get(f"/api/v1/files/vault/{vid}")
        assert got.status_code == 200 and got.data == blob1 and got.headers["ETag"] == f'"{etag1}"'
        assert "no-store" in got.headers.get("Cache-Control", "")
        conflict = authed.put(
            f"/api/v1/files/vault/{vid}", data=blob1 + b"2", headers={**hdr, "If-Match": '"stale"'}
        )
        assert conflict.status_code == 409
        saved2 = authed.put(
            f"/api/v1/files/vault/{vid}", data=blob1 + b"2", headers={**hdr, "If-Match": f'"{etag1}"'}
        )
        assert saved2.status_code == 200
        bks = authed.get("/api/v1/ops/vault.backups", query_string={"id": vid}).get_json()["result"][
            "backups"
        ]
        assert len(bks) == 1
        assert (
            authed.post(
                "/api/v1/ops/vault.delete",
                json={"id": vid, "delete_file": True, "confirm": True},
                headers=hdr,
            ).status_code
            == 200
        )
        # A new vault in a bucket that does not exist yet makes the bucket; a later save never does.
        from opsdesk.core import backups as core_backups
        from opsdesk.s3client import MemoryS3

        store, cid = MemoryS3(), "s1"
        core_backups.save_s3_connections(
            am.container, {cid: {"name": "s", "endpoint": "https://s3.example.com"}}
        )
        monkeypatch.setattr(core_backups, "s3_client", lambda *a, **k: store)
        monkeypatch.setattr(core_backups, "_open_s3", lambda *a, **k: store)
        made = authed.post(
            "/api/v1/ops/vault.create_slot",
            json={"name": "S3", "source": "s3", "s3_cid": cid, "s3_bucket": "new-vault", "s3_key": "a.kdbx"},
            headers=hdr,
        ).get_json()["result"]["vault"]["id"]
        url = f"/api/v1/files/vault/{made}"
        assert "NoSuchBucket" in authed.put(url, data=blob1, headers=hdr).get_data(as_text=True)
        assert authed.put(url, data=blob1, headers={**hdr, "If-None-Match": "*"}).status_code == 200
        assert authed.get(url).data == blob1

        # Damaged vaults.json refuses writes and leaves the file untouched.
        reg_path = tmp_path / "api" / "state" / "vaults.json"
        if reg_path.exists():
            reg_path.write_text("{damaged")
            damaged = authed.post(
                "/api/v1/ops/vault.create_slot", json={"name": "Nope", "source": "local"}, headers=hdr
            )
            assert damaged.status_code == 500
            assert reg_path.read_text() == "{damaged"
            reg_path.write_text("{}")

    # Outstanding CVEs on the fake backend: demo stored result, filters, notes and totals
    with open_app(tmp_path, "cves-demo", env={"OPSDESK_VPN_BACKEND": "fake"}) as (_am, _f, _c, authed2):
        cves = authed2.get("/api/v1/ops/security.cves").get_json()["result"]
        assert cves["ready"] and cves["servers"] and cves["items"] and cves["notes"]
        assert any("Docker image updates are not covered" in n for n in cves["notes"])
        assert cves["lists_at"] > 0 and cves["lists"]
        attacked = authed2.get("/api/v1/ops/security.cves?attacked=true").get_json()["result"]["items"]
        assert attacked and all(r["attacked"] for r in attacked)
        host_id = next(
            s["host_id"]
            for s in cves["servers"]
            if any(r["server_id"] == s["host_id"] for r in cves["items"])
        )
        one = authed2.get(
            "/api/v1/ops/security.cves", query_string={"server": host_id, "state": "waiting"}
        ).get_json()["result"]
        assert one["servers"] and one["servers"][0]["host_id"] == host_id
        assert one["items"] and all(
            r["server_id"] == host_id and r["state"] == "waiting" for r in one["items"]
        )
        assert any(s["name"] for s in cves["servers"] if s["waiting_only"])
        assert any(not s["ok"] and s["error"] for s in cves["servers"])
        assert any(s["eol"] and s["eol"]["date"] for s in cves["servers"])

        # A new stack on a managed server: a risky file needs those exact risks accepted.
        op(authed2, "patching.overview")
        hosts = {s["name"]: s["host_id"] for s in op(authed2, "docker.servers")["servers"]}
        compose = (
            "services:\n  web:\n    image: nginx\n    privileged: true\n    ports:\n      - 80:80\n"
            "    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"
        )
        new = {"name": "shop", "compose": compose}
        risks = op(authed2, "docker.stack_check", host_id=hosts["nas"], **new)["risks"]
        assert len(risks) == 2 and "privileged" in risks[0] and "Docker socket" in risks[1]
        for accepted in ([], risks[:1], [*risks, "more"]):
            args = {**new, "host_id": hosts["nas"], "accepted_risks": accepted}
            assert "Accept these risks" in op(authed2, "docker.stack_create", 409, **args)
        busy = {**new, "host_id": hosts["uk-vps"], "accepted_risks": risks}
        assert "Port 80" in op(authed2, "docker.stack_create", 409, **busy)
        here = {"host_id": hosts["nas"], "name": "shop"}
        secret = {**new, **here, "env": "DB_PASSWORD=hunter2hunter\n", "accepted_risks": risks}
        assert op(authed2, "docker.stack_create", **secret)["started"]
        assert "already a folder" in op(authed2, "docker.stack_create", 502, **secret)
        got = op(authed2, "docker.stack", **here)
        assert got["env_keys"] == ["DB_PASSWORD"] and "hunter2" not in json.dumps(got)
        assert "hunter2" not in Path(_am.config.action_log).read_text()
        # One setting, picked from the vault: only its ids are remembered, and typing over it forgets them.
        ref = {"vault": "v-0123abcd", "entry": "AAAAAAAAAAAAAAAAAAAAAA==", "field": "password"}
        one = {**here, "env_set": {"API_TOKEN": "vaultvalue1"}, "accepted_risks": risks}
        op(authed2, "docker.stack_change", 400, **one, vault_refs={"API_TOKEN": {**ref, "field": "notes"}})
        op(authed2, "docker.stack_change", **one, vault_refs={"API_TOKEN": ref})
        got = op(authed2, "docker.stack", **here)
        assert got["env_keys"] == ["DB_PASSWORD", "API_TOKEN"] and got["vault_refs"] == {"API_TOKEN": ref}
        assert "vaultvalue1" not in json.dumps(got) + Path(_am.config.action_log).read_text()
        op(authed2, "docker.stack_change", **one)
        assert op(authed2, "docker.stack", **here)["vault_refs"] == {}
        op(authed2, "docker.stack_change", **here, env_unset=["API_TOKEN"], accepted_risks=risks)
        assert op(authed2, "docker.stack", **here)["env_keys"] == ["DB_PASSWORD"]
        assert op(authed2, "docker.stack_stop", **here)["containers"][0]["state"] == "exited"
        assert op(authed2, "docker.stack_start", **here)["started"]  # accepted when it was made
        broken = {**here, "compose": "services:\n  web:\n    image: broken\n"}
        assert op(authed2, "docker.stack_change", **broken)["restored"]
        assert "Type the stack name" in op(authed2, "docker.stack_remove", 400, **here, confirm="no")
        op(authed2, "docker.stack_remove", **here, confirm="shop")
        names = [s["name"] for s in op(authed2, "docker.stacks", host_id=hosts["nas"])["stacks"]]
        assert "shop" not in names
        assert "stack name" in op(authed2, "docker.stack", 400, host_id=hosts["nas"], name="../etc")


def test_add_server_through_the_api(tmp_path):
    with open_app(tmp_path, "addsrv") as (am, _, _, authed):
        hdr = {"X-CSRF-Token": authed.get("/api/v1/session").get_json()["result"]["csrf"]}
        code = authed.post("/api/v1/ops/patching.join_start", json={"name": "worker"}, headers=hdr).get_json()
        code = code["result"]["code"]
        st = authed.get("/api/v1/ops/patching.onboard_status", query_string={"code": code}).get_json()[
            "result"
        ]
        assert st["kind"] == "join" and st["state"]["state"] == "joining"
        assert st["command"].endswith("/join/%s' | sh" % code)
        script = am.app.test_client().get("/join/" + code).get_data(as_text=True)  # no sign-in needed
        assert script.startswith("#!/bin/sh\nset -- ") and code in script and "wg-quick@" in script

        def op(op_name, **body):
            return authed.post("/api/v1/ops/patching." + op_name, json=body, headers=hdr)

        assert op("join_start", name="far", mode="internet").status_code == 409  # no public address yet
        saved = op("public_address_save", url="vpn.example.com:9443").get_json()["result"]
        assert saved["url"] == "https://vpn.example.com:9443"
        assert op("join_start", name="far", mode="internet").status_code == 200
        sealed = op("join_start", name="sealed1", mode="sealed").get_json()["result"]
        assert sealed["command"].endswith("| base64 -d | gunzip | sh") and len(sealed["command"]) < 4095
        kept = authed.get("/api/v1/ops/patching.onboard_status", query_string={"code": sealed["code"]})
        assert kept.get_json()["result"]["command"] == ""  # it holds a private key: shown once
        gone = authed.get("/api/v1/ops/patching.onboard_status", query_string={"code": "x" * 32})
        assert gone.status_code == 404


def test_network_records_and_one_write_per_part(tmp_path):
    with open_app(tmp_path, "net") as (am, fake, client, authed):
        hdr = {"X-CSRF-Token": authed.get("/api/v1/session").get_json()["result"]["csrf"]}
        net = authed.get("/api/v1/ops/network.summary").get_json()["result"]["network"]
        assert net["id"] == "network"
        for part in ("vpn", "dns", "lan", "services"):
            assert {"key", "label", "tone", "since", "detail"} <= set(net[part]["state"])
        assert isinstance(net["vpn"]["up_since"], int)  # a timestamp, not "3 min ago"

        def post(op, body):
            r = authed.post(f"/api/v1/ops/{op}", json=body, headers=hdr)
            assert r.status_code == 200, r.get_json()
            return r.get_json()["result"]

        post(
            "network.apply",
            {
                "lan_access": True,
                "client_to_client": True,
                "lan_subnet": "",
                "split_clients": [],
                "exact": True,
            },
        )
        after = authed.get("/api/v1/ops/network.summary").get_json()["result"]["network"]
        assert after["lan"]["state"]["key"] == "on"

        post(
            "services.save",
            {"name": "ssh", "address": "10.8.0.50:22", "kind": "tcp"},
        )
        svcs = authed.get("/api/v1/ops/network.services").get_json()["result"]["services"]
        mine = next(s for s in svcs if s["name"] == "ssh")
        assert mine["id"].startswith("svc-") and mine["state"]["key"] in ("up", "slow", "down", "never")
        # changing it keeps its id and history; pausing it stops the checks and is a state of its own
        post("services.save", {"service_id": mine["id"], "name": "web", "kind": "web",
                               "address": "https://10.8.0.50/a b", "text": "hi"})  # fmt: skip
        post("services.pause", {"service_id": mine["id"], "paused": True})
        svcs = authed.get("/api/v1/ops/network.services").get_json()["result"]["services"]
        web = next(s for s in svcs if s["id"] == mine["id"])
        assert (web["kind"], web["path"], web["port"], web["state"]["key"]) == (
            "https",
            "/a%20b",
            443,
            "paused",
        )
        assert len(web["hours"]) == 24
        got = authed.get("/api/v1/ops/services.detail?service_id=" + mine["id"]).get_json()["result"]
        assert len(got["history"]["days"]) == 90 and set(got["history"]["uptime"]) == {
            "24h",
            "7d",
            "30d",
            "90d",
        }
        rows = authed.get("/api/v1/ops/services.dns_lookup?name=example.com").get_json()["result"]["rows"]
        assert rows and all({"server", "ms", "said", "records"} <= set(r) for r in rows)
        # an app is a check with an address to open: the one checked, or one of its own
        app = {"service_id": mine["id"], "kind": "web", "address": "http://10.8.0.50:81/x", "link": "same"}
        saved = post("services.save", {**app, "section": "Media", "icon": "film"})
        assert saved["check"]["link"] == "http://10.8.0.50:81/x"
        for bad in ({"link": "javascript:alert(1)"}, {"icon": "../x"}, {"kind": "ping", "address": "a"}):
            r = authed.post("/api/v1/ops/services.save", json={**app, **bad}, headers=hdr)
            assert r.status_code == 400, bad
        post("services.remove", {"service_id": mine["id"]})

        # what the real helper stores
        fake.zone_status = {**fake.zone_status, "server": {**fake.dns_server, "paused_until": 1797300000}}
        post("dns.pause", {"choice": "5"})
        paused = authed.get("/api/v1/ops/network.summary").get_json()["result"]["network"]["dns"]
        assert paused["state"]["key"] == "paused" and paused["blocking"]["paused_until"] > 0

        # DNS and zone writes drop the helper's cached reads at once.
        c = am.container.helper_client
        c._reads["dns-status"] = (0.0, "{}")
        post("dns.save", {"dns1": "9.9.9.9"})
        assert "dns-status" not in c._reads
        c._reads["zone-status"] = (0.0, "{}")
        post("dns.zone_add_record", {"name": "nas", "answer": "192.168.0.50"})
        assert "zone-status" not in c._reads
