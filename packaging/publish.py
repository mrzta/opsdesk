#!/usr/bin/python3 -I
"""Mark a published OpsDesk image with a version tag on Gitea and keep only the newest KEEP tags.

    publish.py TAG

OpsDesk is distributed as the Docker image ztariq129/opsdesk:latest, so there is no release page:
the plain git tag tells the app that a newer image exists (next-version.py works out the number). Release
pages on Gitea are only for the Windows app (publish-desktop.py).
Environment: GITEA_URL (e.g. https://git.dev-ops.uk), GITEA_REPO (owner/name),
GITEA_TOKEN (write:repository), KEEP (default 30), DRY_RUN=1 to only print.
"""

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")


def version_key(v):
    m = VERSION_RE.match(v)
    return tuple(int(x) for x in m.groups()) if m else (-1, -1, -1)


def newest_first(versions):
    return sorted(versions, key=version_key, reverse=True)


def to_prune(versions, keep):
    """Versions beyond the newest `keep` (only well-formed x.y.z versions are ever pruned)."""
    good = [v for v in versions if not v.startswith("desktop-v") and VERSION_RE.match(v)]
    return newest_first(good)[keep:]


class Gitea:
    def __init__(self, url, repo, token, dry_run=False):
        if not url.startswith("https://"):
            raise SystemExit("GITEA_URL must be an https:// URL")
        self.url, self.repo, self.token, self.dry = url.rstrip("/"), repo, token, dry_run

    def call(self, method, path, body=None, ok=(200, 201, 204)):
        if self.dry and method != "GET":
            print("DRY-RUN %s %s" % (method, path))
            return {}
        headers = {"Authorization": "token " + self.token, "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)  # noqa: S310
        try:
            with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310 (fixed https URL)
                raw = r.read()
                return json.loads(raw) if raw and r.headers.get_content_type() == "application/json" else {}
        except urllib.error.HTTPError as e:
            if e.code in ok:
                return {}
            detail = e.read()[:300].decode("utf-8", "replace")
            raise SystemExit("%s %s -> %d %s" % (method, path, e.code, detail)) from e

    def pages(self, kind):
        out, page = [], 1
        while True:
            batch = self.call("GET", "/api/v1/repos/%s/%s?limit=50&page=%d" % (self.repo, kind, page))
            out += batch
            if len(batch) < 50:
                return out
            page += 1

    def create_tag(self, tag):
        body = {"tag_name": tag, "message": "OpsDesk VPN " + tag}
        if os.environ.get("TARGET"):
            body["target"] = os.environ["TARGET"]
        return self.call("POST", "/api/v1/repos/%s/tags" % self.repo, body)

    def delete_tag(self, tag, release=None):
        """An old version; one from before 2026-12-23 still has a release page, which goes first."""
        if release:
            self.call("DELETE", "/api/v1/repos/%s/releases/%s" % (self.repo, release["id"]), ok=(204, 404))
        self.call("DELETE", "/api/v1/repos/%s/tags/%s" % (self.repo, urllib.parse.quote(tag)), ok=(204, 404))


def main(argv):
    if len(argv) != 1:
        raise SystemExit(__doc__)
    tag = argv[0]
    if not VERSION_RE.match(tag):
        raise SystemExit("tag must look like v1.2.3, got %r" % tag)
    keep = int(os.environ.get("KEEP", "30"))
    g = Gitea(
        os.environ["GITEA_URL"],
        os.environ["GITEA_REPO"],
        os.environ["GITEA_TOKEN"],
        dry_run=os.environ.get("DRY_RUN") == "1",
    )
    tags = [t["name"] for t in g.pages("tags")]
    if tag not in tags:
        g.create_tag(tag)
        tags.append(tag)
    print("tagged %s" % tag)
    old = to_prune(tags, keep)
    releases = {r["tag_name"]: r for r in g.pages("releases")} if old else {}
    for t in old:
        print("pruning %s" % t)
        g.delete_tag(t, releases.get(t))


if __name__ == "__main__":
    main(sys.argv[1:])
