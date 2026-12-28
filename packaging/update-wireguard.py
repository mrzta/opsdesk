#!/usr/bin/env python3
"""Bring WireGuard inside the Windows app to its newest version. Changes files only; prints what changed, or
nothing when it is current. Run from the repository root with Go installed.
.github/workflows/wireguard.yml does that every week.

The Go code comes through Go's module proxy and is checked against its public checksum list. The driver's
address and SHA-256 come from WireGuard's own Windows module, so they are covered by that check too.
"""

import json
import re
import subprocess
from pathlib import Path

WINDOWS = "golang.zx2c4.com/wireguard/windows"
MODULES = (WINDOWS, "golang.zx2c4.com/wireguard")
DRIVER = re.compile(
    r"(https://download\.wireguard\.com/wireguard-nt/wireguard-nt-([0-9][0-9.]*)\.zip),([0-9a-f]{64})\)"
)


def go(*args):
    return subprocess.run(["go", *args], cwd="desktop", capture_output=True, text=True, check=True).stdout


def folder(module):
    return Path(json.loads(go("mod", "download", "-json", module))["Dir"])


def rules(module):
    """The firewall code this app carries a shortened copy of."""
    return {p.name: p.read_bytes() for p in (folder(module) / "tunnel" / "firewall").glob("*.go")}


def put(path, old, new):
    text = Path(path).read_text()
    if text.count(old) != 1:
        raise SystemExit("%s: expected exactly one %r" % (path, old))
    Path(path).write_text(text.replace(old, new))


def main():
    newer = []
    for module in MODULES:
        have = json.loads(go("list", "-m", "-json", module))["Version"]
        info = json.loads(go("list", "-m", "-u", "-json", module)).get("Update")
        if info:
            newer.append((module, have, info["Version"]))
    if not newer:
        return
    for module, have, want in newer:
        if module == WINDOWS and rules("%s@%s" % (module, have)) != rules("%s@%s" % (module, want)):
            raise SystemExit(
                "WireGuard %s changed its firewall rules. desktop/internal/vpn/firewall copies them: "
                "compare the two by hand, then update." % want
            )
    go("get", *("%s@%s" % (module, want) for module, _have, want in newer))
    go("mod", "tidy")
    said = ["%s %s" % (m.removeprefix("golang.zx2c4.com/"), want) for m, _have, want in newer]

    found = DRIVER.search((folder(WINDOWS) / "Makefile").read_text())
    if not found:
        raise SystemExit("WireGuard's Windows module no longer says which driver it uses")
    url, version, sha256 = found.groups()
    build = Path("desktop/build.sh").read_text()
    old_url = re.search(r"^driver_url=(\S+)$", build, re.M).group(1)
    old_sha = re.search(r"^driver_sha256=(\S+)$", build, re.M).group(1)
    if (old_url, old_sha) != (url, sha256):
        put("desktop/build.sh", "driver_url=" + old_url, "driver_url=" + url)
        put("desktop/build.sh", "driver_sha256=" + old_sha, "driver_sha256=" + sha256)
        said.append("driver " + version)

    log = Path("CHANGELOG.md").read_text()
    head = re.search(r"^## .*Unreleased.*\n+", log, re.M)
    if not head:
        raise SystemExit("CHANGELOG.md has no Unreleased part")
    entry = "- **Windows app: the newest WireGuard** (%s).\n" % ", ".join(said)
    Path("CHANGELOG.md").write_text(log[: head.end()] + entry + log[head.end() :])
    print(", ".join(said))


main()
