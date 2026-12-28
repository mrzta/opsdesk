"""Every feature once through /api/v1, as the interface uses it: the answer, what reached the root
helper, and the refusals."""

import io
import runpy
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from conftest import csrf_of, op, open_app, session_csrf

FAKE = {"OPSDESK_VPN_BACKEND": "fake"}


def names(fake, *skip):
    return [c[0] for c in fake.calls if c[0] not in skip]


def post_file(c, path, field, files, **data):
    return c.post(
        "/api/v1/files/" + path,
        data={field: [(io.BytesIO(b), n) for n, b in files], **data},
        headers={"X-CSRF-Token": session_csrf(c)},
        content_type="multipart/form-data",
    )


def test_clients_life_cycle(authed, fake):
    clients = op(authed, "clients.list")["clients"]
    name = clients[0]["name"]
    fake.calls.clear()
    op(authed, "clients.disable", name=name)
    op(authed, "clients.enable", name=name)
    assert {"off", "on"} <= {str(c[0]) for c in fake.calls} or len(fake.calls) >= 2
    assert op(authed, "clients.add", 400, name="bad name!", profile="full")
    assert op(authed, "clients.add", 400, name="ok", profile="sideways")
    op(authed, "clients.set_details", name=name, note="kitchen", owner="sam")
    op(authed, "clients.set_expiry", name=name, expiry="never")
    assert name in op(authed, "clients.export_csv")["csv_text"]
    res = op(authed, "clients.bulk", action="disable", names=[name])["results"]
    assert res == [{"name": name, "ok": True, "error": ""}]
    assert "Type the number" in op(authed, "clients.bulk", 400, action="remove", names=[name])
    assert op(authed, "clients.bulk", action="remove", names=[name], confirm="1")["results"][0]["ok"]


def test_a_device_never_turns_itself_off(authed, fake):
    """Turned off through its own VPN, a device could not reach the page to turn itself on again."""
    phone = {"environ_overrides": {"REMOTE_ADDR": "10.8.0.2"}}
    head = {"X-CSRF-Token": session_csrf(authed)}
    rows = authed.get("/api/v1/ops/clients.list", **phone).get_json()["result"]["clients"]
    assert [r["name"] for r in rows if r["this_device"]] == ["phone"]
    assert not any(r["this_device"] for r in op(authed, "clients.list")["clients"])
    fake.calls.clear()
    r = authed.post("/api/v1/ops/clients.disable", json={"name": "phone"}, headers=head, **phone)
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "own_device"
    both = {"action": "disable", "names": ["phone", "nas"]}
    r = authed.post("/api/v1/ops/clients.bulk", json=both, headers=head, **phone)
    assert [x["ok"] for x in r.get_json()["result"]["results"]] == [False, True]
    assert [c for c in fake.calls if c[0] == "off"] == [("off", "nas")]
    op(authed, "clients.disable", name="phone")  # from anywhere else it still works


def test_client_files_and_invites(app_mod, authed):
    client = app_mod.app.test_client()
    name = op(authed, "clients.list")["clients"][0]["name"]
    r = authed.get("/api/v1/files/clients/%s/config" % name)
    assert r.status_code == 200 and "%s.conf" % name in r.headers["Content-Disposition"]
    r = authed.get("/api/v1/files/clients/bad%20name!/config")
    assert r.status_code == 404 and r.get_json()["error"]["code"]
    assert client.get("/api/v1/files/clients/%s/config" % name).status_code == 401

    token = op(authed, "invites.create", name=name)["token"]
    page = client.get("/i/" + token)
    assert name in page.get_data(as_text=True) and page.headers["Cache-Control"] == "no-store"
    assert client.get("/i/%s/download" % token).status_code == 403  # opening the page grants nothing
    opened = client.post("/i/%s/open" % token, data={"csrf": csrf_of(page)})
    assert "Scan it" in opened.get_data(as_text=True)
    assert client.get("/i/%s/download" % token).status_code == 200
    other = app_mod.app.test_client()
    assert "already been used" in other.get("/i/" + token).get_data(as_text=True)
    assert other.get("/i/%s/download" % token).status_code == 403


def test_backup_download_upload_and_restore(authed, fake):
    r = authed.get("/api/v1/files/backup")
    assert (
        r.status_code == 200
        and r.mimetype == "application/gzip"
        and ".tar.gz" in r.headers["Content-Disposition"]
    )
    r = post_file(authed, "backup", "archive", [("b.tar.gz", r.data or b"x")])
    assert r.status_code == 200
    bid = r.get_json()["result"]["backup_id"]
    op(authed, "backups.preview", backup_id=bid)
    assert op(authed, "backups.restore", 400, backup_id=bid)  # needs the confirmation
    op(authed, "backups.discard", backup_id=bid)
    r = authed.post("/api/v1/files/backup", headers={"X-CSRF-Token": session_csrf(authed)})
    assert r.status_code == 400 and "Choose a backup" in r.get_json()["error"]["message"]
    fake.fail["backup-create"] = "tar failed"
    r = authed.get("/api/v1/files/backup")
    assert r.status_code == 502 and "tar failed" in r.get_json()["error"]["message"]

    # The first start's restore link: never from https down to http, and http only with a checksum.
    fetch = runpy.run_path(str(Path(__file__).parents[1] / "docker" / "fetch.py"))
    assert fetch["main"]("http://backup.example/b.tgz", "/dev/null") == 1
    follow = fetch["_WebOnly"]().redirect_request
    with pytest.raises(urllib.error.URLError):
        follow(urllib.request.Request("https://a.example/"), None, 302, "", {}, "http://a.example/")
    assert follow(urllib.request.Request("https://a.example/"), None, 302, "", {}, "https://b.example/")


def test_upload_limits_and_csrf(app_mod, authed):
    from dataclasses import replace

    app_mod.container.config = replace(app_mod.config, backup_max_upload=1000)
    r = post_file(authed, "backup", "archive", [("b.tar.gz", b"x" * 200_000)])
    assert r.status_code == 413 and r.get_json()["error"]["code"] == "too_large"
    r = authed.post("/api/v1/files/backup", data={"archive": (io.BytesIO(b"x"), "b.tar.gz")})
    assert r.status_code == 400  # no CSRF token


def test_every_read_operation_answers_on_the_demo_backend(tmp_path, monkeypatch):
    """No page of the interface opens on an error: each read without required input works."""
    import dataclasses

    from opsdesk.core import REGISTRY
    from opsdesk.web.blueprints.api_v1 import exposed

    with open_app(tmp_path, "reads", env=FAKE) as (_, _, _, c):
        bad = {}
        for spec in REGISTRY.values():
            need = [
                f
                for f in dataclasses.fields(spec.input_type)
                if f.default is dataclasses.MISSING and f.default_factory is dataclasses.MISSING
            ]
            if spec.mode != "read" or need or not exposed(spec):
                continue
            r = c.get("/api/v1/ops/" + spec.id)
            # Reads that need an id, a token or a host say so; none may fail inside.
            if r.status_code >= 500 or (r.status_code != 200 and not r.get_json().get("error")):
                bad[spec.id] = (r.status_code, r.get_json())
        assert not bad
