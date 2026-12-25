"""Docker Hub keeps every replaced image reachable by its hash. This removes the ones a release replaced.

    hub-prune.py digest REPO            print the hash `latest` points at (nothing when there is none)
    hub-prune.py delete REPO HASH...    delete those untagged images; never the one `latest` points at

Signs in with DOCKERHUB_USER and DOCKERHUB_TOKEN from the environment. Stdlib only."""

import base64
import json
import os
import re
import sys
import urllib.error
import urllib.request

TYPES = ", ".join(
    "application/vnd." + t
    for t in (
        "oci.image.index.v1+json",
        "oci.image.manifest.v1+json",
        "docker.distribution.manifest.list.v2+json",
        "docker.distribution.manifest.v2+json",
    )
)


def token(repo, actions):
    login = "%s:%s" % (os.environ["DOCKERHUB_USER"], os.environ["DOCKERHUB_TOKEN"])
    req = urllib.request.Request(  # noqa: S310 - fixed https address
        "https://auth.docker.io/token?service=registry.docker.io&scope=repository:%s:%s" % (repo, actions),
        headers={"Authorization": "Basic " + base64.b64encode(login.encode()).decode()},
    )
    with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
        return json.load(r)["token"]


def manifest(method, repo, ref, auth):
    """(status, hash) of one request for an image."""
    req = urllib.request.Request(  # noqa: S310 - fixed https address
        "https://registry-1.docker.io/v2/%s/manifests/%s" % (repo, ref),
        method=method,
        headers={"Authorization": "Bearer " + auth, "Accept": TYPES},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
            return r.status, r.headers.get("Docker-Content-Digest") or ""
    except urllib.error.HTTPError as e:
        return e.code, ""


def main(action, repo, *hashes):
    if action == "digest":
        print(manifest("HEAD", repo, "latest", token(repo, "pull"))[1])
        return 0
    auth = token(repo, "pull,push,delete")
    status, latest = manifest("HEAD", repo, "latest", auth)
    if status != 200 or not latest:
        print("cannot read latest (%s): nothing deleted" % status)
        return 1
    failed = 0
    for h in sorted(set(hashes)):
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", h) or h == latest:
            print("kept", h)
            continue
        status, _ = manifest("DELETE", repo, h, auth)
        gone = manifest("HEAD", repo, h, auth)[0] == 404
        print("%s %s (%s)" % ("deleted" if gone else "NOT deleted", h, status))
        failed |= not gone
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
