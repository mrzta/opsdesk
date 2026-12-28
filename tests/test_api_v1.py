"""/api/v1 (core operations over HTTP), devices and the /app shell."""

from conftest import open_app


def test_api_v1_reads_writes_and_refusals(tmp_path):
    with open_app(tmp_path, "api") as (am, _, client, authed):
        assert client.get("/api/v1/session").status_code == 401  # login gate
        s = authed.get("/api/v1/session").get_json()["result"]
        assert s["csrf"] and s["api_version"] == 1

        ops = {o["id"]: o for o in authed.get("/api/v1").get_json()["result"]["operations"]}
        assert "health.status" in ops and "clients.list" in ops
        # inputs a client must not choose, and file outputs, are not exposed
        assert "invites.open" not in ops and "backups.create" not in ops

        r = authed.get("/api/v1/ops/health.status")
        assert r.status_code == 200 and r.get_json()["ok"] is True
        assert authed.get("/api/v1/ops/no.such").status_code == 404

        write = next(o["id"] for o in ops.values() if o["mode"] == "write")
        assert authed.get(f"/api/v1/ops/{write}").status_code == 405
        assert authed.post(f"/api/v1/ops/{write}", json={}).status_code == 400  # no CSRF token

        hdr = {"X-CSRF-Token": s["csrf"]}
        bad = authed.post("/api/v1/ops/clients.list", json={"nope": 1}, headers=hdr)
        assert bad.status_code == 400 and bad.get_json()["error"]["code"] == "invalid_input"
        ok = authed.post("/api/v1/ops/clients.list", json={}, headers=hdr)
        assert ok.status_code == 200 and ok.get_json()["ok"] is True


def test_network_records_and_one_write_per_part(tmp_path):
    with open_app(tmp_path, "net") as (am, fake, client, authed):
        hdr = {"X-CSRF-Token": authed.get("/api/v1/session").get_json()["result"]["csrf"]}
        net = authed.get("/api/v1/ops/network.summary").get_json()["result"]["network"]
        assert net["id"] == "network"
        for part in ("vpn", "dns", "lan"):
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
