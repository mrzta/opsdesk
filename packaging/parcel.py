#!/usr/bin/env python3
"""Hands a file from one build machine to the next through a draft release, which only the project's own
accounts and jobs can see.

  parcel.py put <name> <file>              keep the file under this name; prints its SHA-256
  parcel.py get <name> <sha256> <folder>   fetch it, only if it is exactly that file
  parcel.py drop <name>                    remove it

Needs GITEA_URL, GITEA_REPO and GITEA_TOKEN. Standard library only: it also runs on the Windows machine."""

import hashlib
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

BASE = os.environ["GITEA_URL"].rstrip("/")
API = "%s/api/v1/repos/%s/releases" % (BASE, urllib.parse.quote(os.environ["GITEA_REPO"], safe="/"))
LIMIT = 100 << 20
PATIENCE = 300  # seconds; a release restarts OpsDesk, and with it the names and the VPN this machine uses


def call(method, url, data=None, kind="application/json"):
    headers = {"Authorization": "token " + os.environ["GITEA_TOKEN"], "Content-Type": kind}
    request = urllib.request.Request(url, data, headers, method=method)  # noqa: S310 - our own Gitea
    end = time.monotonic() + PATIENCE
    while True:
        try:
            with urllib.request.urlopen(request, timeout=300) as r:  # noqa: S310 - our own Gitea
                return r.read(LIMIT)
        except urllib.error.HTTPError:
            raise
        except urllib.error.URLError as e:  # only what cannot have been done already
            never_sent = isinstance(e.reason, (socket.gaierror, ConnectionRefusedError))
            if not (never_sent or method == "GET") or time.monotonic() > end:
                raise
            time.sleep(10)


def find(name):
    drafts = json.loads(call("GET", API + "?draft=true&limit=50"))
    return [r for r in drafts if r["draft"] and r["tag_name"] == name]


def drop(name):
    for r in find(name):
        call("DELETE", "%s/%d" % (API, r["id"]))
    # Gitea keeps the draft's tag name as an entry of its own.
    try:
        call("DELETE", "%s/tags/%s" % (API.rsplit("/", 1)[0], urllib.parse.quote(name, safe="")))
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise


def main():
    what, name = sys.argv[1:3]
    if what == "put":
        path = Path(sys.argv[3])
        data = path.read_bytes()
        drop(name)
        body = {
            "tag_name": name,
            "name": name,
            "draft": True,
            "body": "On its way to the next build machine.",
        }
        made = json.loads(call("POST", API, json.dumps(body).encode()))
        where = "%s/%d/assets?name=%s" % (API, made["id"], urllib.parse.quote(path.name))
        call("POST", where, data, "application/octet-stream")
        print(hashlib.sha256(data).hexdigest())
    elif what == "get":
        want, folder = sys.argv[3], Path(sys.argv[4])
        found = find(name)
        if len(found) != 1 or len(found[0]["assets"]) != 1:
            raise SystemExit("no single file waits under " + name)
        asset = found[0]["assets"][0]
        data = call("GET", BASE + urllib.parse.urlsplit(asset["browser_download_url"]).path)
        if hashlib.sha256(data).hexdigest() != want:
            raise SystemExit("the file is not the one that was built")
        (folder / Path(asset["name"]).name).write_bytes(data)
        print(asset["name"])
    elif what == "drop":
        drop(name)
    else:
        raise SystemExit(__doc__)


main()
