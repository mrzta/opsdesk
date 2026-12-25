"""OpsDesk release checks, Docker update path and next-version scenarios."""

import runpy
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from conftest import ROOT

from opsdesk.config import Config
from opsdesk.services.updates import UpdateService


def _service(sub, version="1.4.0", fetch=None, hub=lambda: "1.4.0"):
    cfg = Config(
        root=ROOT,
        state=str(sub),
        update_settings_file=str(sub / "updates.json"),
        version=version,
        backend="system",
    )
    clock = type("Clock", (), {"time": lambda self: 1_800_000_000})()
    return UpdateService(lambda: cfg, clock, fetch_json=fetch or (lambda url, cfg: []), fetch_hub=hub)


def test_update_settings_token_is_sealed_and_token_stripped_on_redirect(tmp_path, monkeypatch):
    sub = tmp_path / "tok"
    sub.mkdir()
    svc = _service(sub)
    cfg = svc.load_settings()
    cfg["token"] = "sekrit"
    svc.save_settings(cfg)
    raw = (sub / "updates.json").read_text()
    assert "sekrit" not in raw
    assert svc.load_settings()["token"] == "sekrit"

    seen = []
    ports = [0, 0]

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append((self.path, self.headers.get("Authorization")))
            if self.path in ("/start", "/same"):
                self.send_response(302)
                self.send_header(
                    "Location",
                    f"http://127.0.0.1:{ports[1] if self.path == '/start' else ports[0]}/target",
                )
                self.end_headers()
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

        def log_message(self, *a):
            pass

    srv1, srv2 = (
        ThreadingHTTPServer(("127.0.0.1", 0), Handler),
        ThreadingHTTPServer(("127.0.0.1", 0), Handler),
    )
    ports[0], ports[1] = int(srv1.server_address[1]), int(srv2.server_address[1])
    for s in (srv1, srv2):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        from opsdesk.services.updates import http_get_json

        cfg = {"server_url": f"http://127.0.0.1:{ports[0]}", "repo": "o/r", "token": "sekrit"}
        http_get_json(f"http://127.0.0.1:{ports[0]}/start", cfg)
        http_get_json(f"http://127.0.0.1:{ports[0]}/same", cfg)
    finally:
        srv1.shutdown()
        srv2.shutdown()
    assert {("/start", "token sekrit"), ("/target", None), ("/target", "token sekrit")} <= set(seen)

    desktop_feed = _service(
        sub,
        fetch=lambda url, cfg: (
            [
                {"name": "v1.6.0", "commit": {"created": "2026-12-23"}},
                {"name": "v1.5.0"},
                {"name": "desktop-v1.1.0"},
                {"name": "app-v9.0.0"},
            ]
            if "/tags?" in url
            else [
                {"tag_name": "v1.5.0"},
                {"tag_name": "desktop-v1.0.0"},
                {"tag_name": "app-v9.1.0", "prerelease": True},
            ]
            if "/releases?" in url
            else {}
        ),
    )
    rows = desktop_feed.fetch_releases({"server_url": "https://example.invalid", "repo": "o/r", "token": ""})
    assert [row["tag"] for row in rows] == ["v1.5.0", "v1.6.0"]
    seen_new = desktop_feed.check(
        {**desktop_feed.load_settings(), "server_url": "https://example.invalid", "repo": "o/r"}
    )
    assert seen_new["update_available"] and seen_new["latest"]["version"] == "1.6.0"
    pre = {
        **desktop_feed.load_settings(),
        "server_url": "https://example.invalid",
        "repo": "o/r",
        "include_prereleases": True,
    }
    assert desktop_feed.check(pre)["latest"]["version"] == "1.6.0"  # never the Windows app's app-v tags

    # The Windows app is offered only as a signed installer.
    def released(tag, *names):
        return {
            "tag": tag,
            "assets": [
                {"name": n, "browser_download_url": "https://x.invalid/%s/%s" % (tag, n)} for n in names
            ],
        }

    msi = "OpsDesk-VPN-1.3.0-x64.msi"
    offered = svc.desktop_tray(
        {},
        [
            released("desktop-v1.3.0", msi, "SHA256SUMS", msi + ".sig"),
            released("desktop-v1.4.0", "OpsDesk-VPN-1.4.0-x64.msi", "SHA256SUMS"),
            released("desktop-v1.5.0", "OpsDeskTray.exe", "SHA256SUMS", "OpsDeskTray.sig"),
        ],
    )
    assert offered == {"version": "1.3.0", "url": "https://x.invalid/desktop-v1.3.0/"}

    # Without a source of their own, owners hear about the newest image on Docker Hub; a feed saved by an
    # older version is not a choice of theirs, so it is not used.
    svc.save_settings({"server_url": "https://old.invalid", "repo": "o/r"})
    hub = _service(sub, hub=lambda: "1.7.0").check(force=True)
    assert hub["update_available"] and hub["latest"]["version"] == "1.7.0" and not hub["error"]
    assert "Docker Hub" in _service(sub, hub=lambda: 1 / 0).check(force=True)["error"]

    # Without a feed of the owner's own, the app's versions come from the feed the image was built with.
    # They are kept for an hour, survive OpsDesk's own check, and a server that is away keeps the last answer.
    files = (msi, "SHA256SUMS", msi + ".sig")
    msi2 = [{"name": n, "browser_download_url": "https://x.invalid/a/" + n} for n in files]
    asked = []

    def feed(url, cfg):
        asked.append((url, cfg["token"]))
        return [{"tag_name": "desktop-v1.3.0", "assets": msi2}]

    away = _service(sub, fetch=lambda url, cfg: 1 / 0, hub=lambda: "1.8.0")
    assert away.refresh_app(0)[1] and not asked
    monkeypatch.setattr("opsdesk.services.updates.APP_FEED", "https://git.invalid/o/r")
    app = _service(sub, fetch=feed, hub=lambda: "1.8.0")
    want = ({"version": "1.3.0", "url": "https://x.invalid/a/"}, "")
    assert app.refresh_app(3600) == app.refresh_app(3600) == want
    assert asked == [("https://git.invalid/api/v1/repos/o/r/releases?limit=30", "")]
    assert app.check(force=True)["tray"] == want[0] == away.refresh_app(0)[0] and away.refresh_app(0)[1]

    publish_mod = runpy.run_path(str(ROOT / "packaging" / "publish.py"))
    assert publish_mod["to_prune"](
        ["desktop-v1.2.0", "v1.5.0", "v1.4.0", "not-a-version"],
        1,
    ) == ["v1.4.0"]

    # One number for all, from the commit alone; a Windows app that did not change is not published again.
    repo = tmp_path / "repo"
    (repo / "desktop" / "ui").mkdir(parents=True)
    (repo / "frontend" / "src").mkdir(parents=True)
    (repo / "frontend" / "desktop").mkdir(parents=True)

    def git(*args):
        who = ("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false")
        subprocess.run(["git", "-C", str(repo), *who, *args], check=True, capture_output=True)

    def push(name, text="x"):
        (repo / name).write_text(text)
        git("add", ".")
        git("commit", "-m", name)
        script = [sys.executable, str(ROOT / "packaging" / "next-version.py")]
        run = (subprocess.run([*script, *a], cwd=repo, capture_output=True, text=True) for a in KINDS)
        return [r.stdout.strip() for r in run]

    KINDS: tuple[list[str], ...] = ([], ["--desktop"])
    git("init")
    git("commit", "--allow-empty", "-m", "before")
    for old in ("v3.1.9", "desktop-v1.10.0"):
        git("tag", old)
    assert push("pyproject.toml", '[project]\nversion = "3.2.0"\n') == [
        "3.2.0",
        "desktop-v3.2.0",
    ]
    for new in ("v3.2.0", "desktop-v3.2.0"):
        git("tag", new)
    assert push("desktop/README.md") == ["3.2.1", ""]
    assert push("desktop/ui/a_test.go") == ["3.2.2", ""]
    assert push("desktop/ui/a.go") == ["3.2.3", "desktop-v3.2.3"]
    git("tag", "desktop-v3.2.3")
    # The exact commit already released gives nothing.
    same = subprocess.run(
        [sys.executable, str(ROOT / "packaging" / "next-version.py"), "--desktop"],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )
    assert same.stdout.strip() == ""
    assert push("frontend/src/a.ts") == ["3.2.4", "desktop-v3.2.4"]
    git("tag", "desktop-v3.2.4")
    assert push("frontend/desktop/a.ts") == ["3.2.5", "desktop-v3.2.5"]
    git("tag", "v3.2.9")  # a newer one is out: an old commit never replaces it
    assert push("server.py")[0] == ""
