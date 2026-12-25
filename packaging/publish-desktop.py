#!/usr/bin/python3 -I
"""Publish a release of the Windows app (desktop-v...): the installer, checksum and signature, on Gitea."""

import json
import os
import re
import sys
import urllib.parse
import urllib.request


def call(method, url, token, body=None, content_type=None):
    headers = {"Authorization": "token " + token, "Accept": "application/json"}
    data = body
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=data, method=method, headers=headers)  # noqa: S310 - fixed Gitea URL
    with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310 - fixed Gitea URL
        raw = r.read()
        return json.loads(raw) if raw and r.headers.get_content_type() == "application/json" else {}


def outdated(releases, kind, keep=3):
    """The releases of one app beyond its newest ones. Drafts and everything else are left alone."""
    mine = []
    for r in releases:
        m = re.fullmatch(re.escape(kind) + r"-v(\d+)\.(\d+)\.(\d+)", r.get("tag_name") or "")
        if m and not r.get("draft"):
            mine.append((tuple(int(x) for x in m.groups()), r))
    return [r for _, r in sorted(mine, key=lambda x: x[0], reverse=True)[keep:]]


def main():
    if len(sys.argv) != 5:
        raise SystemExit("publish-desktop.py TAG MSI SHA256SUMS SIG")
    tag, msi, sums, sig = sys.argv[1:]
    m = re.fullmatch(r"desktop-v((?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2})", tag)
    if not m:
        raise SystemExit("tag must look like desktop-v1.2.3")
    version = m[1]
    package = os.path.basename(msi)
    if not package.endswith("-%s-x64.msi" % version):
        raise SystemExit("the installer is not the one of this tag: " + package)
    files = [(package, msi), ("SHA256SUMS", sums)]
    if os.path.exists(sig):  # only when the release has a signing key
        files.append((package + ".sig", sig))
    payloads = []
    for name, path in files:
        with open(path, "rb") as stream:
            payloads.append((name, stream.read()))
    base = os.environ["GITEA_URL"].rstrip("/")
    repo = urllib.parse.quote(os.environ["GITEA_REPO"], safe="/")
    token = os.environ["GITEA_TOKEN"]
    target = os.environ.get("TARGET")
    api = base + "/api/v1/repos/" + repo
    releases = call("GET", api + "/releases?limit=100", token)
    release = next((r for r in releases if r.get("tag_name") == tag), None)
    body = json.dumps(
        {
            "tag_name": tag,
            "name": "OpsDesk VPN for Windows " + version,
            "prerelease": False,
            "body": (
                "Download %s and run it. Windows may warn that the publisher is unknown. "
                "To check the file first, run Get-FileHash .\\%s -Algorithm SHA256 in PowerShell and compare "
                "the result with the line in SHA256SUMS. "
                "Do not run it if the values differ." % (package, package)
            ),
            **({"target_commitish": target} if target else {}),
        }
    ).encode()
    created_release = release is None
    if created_release:
        release = call("POST", api + "/releases", token, body, "application/json")
    release_url = api + "/releases/" + str(release["id"]) + "/assets"
    assets = call("GET", release_url + "?limit=100", token)
    assets = assets if isinstance(assets, list) else []

    def is_managed(n):
        return n == "SHA256SUMS" or n.endswith((".msi", ".msi.sig", ".exe", "Tray.sig"))

    temp_names = {name + ".uploading" for name, _ in payloads}
    for asset in assets:
        if str(asset.get("name") or "") in temp_names:
            call("DELETE", release_url + "/" + str(asset["id"]), token)
    uploaded = []
    try:
        for name, data in payloads:
            temp_name = name + ".uploading"
            created = call(
                "POST",
                release_url + "?name=" + urllib.parse.quote(temp_name),
                token,
                data,
                "application/octet-stream",
            )
            if not isinstance(created, dict) or not created.get("id"):
                raise RuntimeError("upload did not return an asset id for " + name)
            uploaded.append((name, created["id"]))
    except BaseException:
        for temp_name, asset_id in uploaded:
            try:
                call("DELETE", release_url + "/" + str(asset_id), token)
            except Exception as cleanup_err:
                print(
                    "warning: could not remove temporary asset %s.uploading: %s" % (temp_name, cleanup_err),
                    file=sys.stderr,
                )
        if created_release:
            try:
                call("DELETE", api + "/releases/" + str(release["id"]), token)
            except Exception as cleanup_err:
                print(
                    "warning: could not remove incomplete release %s: %s" % (tag, cleanup_err),
                    file=sys.stderr,
                )
        raise
    # Every new file is now uploaded on Gitea: swap each into place, then drop any leftover old ones.
    for name, asset_id in uploaded:
        for asset in assets:
            if str(asset.get("name") or "") == name:
                call("DELETE", release_url + "/" + str(asset["id"]), token)
        call(
            "PATCH",
            release_url + "/" + str(asset_id),
            token,
            json.dumps({"name": name}).encode(),
            "application/json",
        )
    uploaded_names = {name for name, _ in uploaded}
    for asset in assets:
        name = str(asset.get("name") or "")
        if is_managed(name) and name not in uploaded_names:
            call("DELETE", release_url + "/" + str(asset["id"]), token)
    if not created_release:
        call("PATCH", api + "/releases/" + str(release["id"]), token, body, "application/json")
    print("published " + tag)
    # Only the newest three stay on the page; the tags stay, the next version number is worked out from them.
    for old in outdated(call("GET", api + "/releases?limit=100", token), "desktop"):
        call("DELETE", api + "/releases/" + str(old["id"]), token)
        print("removed the old release " + old["tag_name"])


if __name__ == "__main__":
    main()
