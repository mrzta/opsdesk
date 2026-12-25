"""Docker Hub client for the Registry tab: repositories, tags, deletes, retention.

Stdlib only. Signs in with a username + access token (Docker Hub -> Account settings ->
Personal access tokens; "Read, Write, Delete" is needed to delete). A MemoryHub stand-in
backs the demo backend and tests.
"""

from __future__ import annotations

import json
import logging
import re
import urllib.error
import urllib.parse
import urllib.request

from opsdesk import USER_AGENT
from opsdesk.logging_setup import degraded

log = logging.getLogger(__name__)

MAX_ANSWER = 16 << 20  # bytes read of any answer
HUB = "https://hub.docker.com"
NAME_RE = re.compile(r"^[a-z0-9]+(?:[._-][a-z0-9]+)*$")
TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")


class HubError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def _version_key(tag):
    """Sort key: semantic versions by number, then anything else by name."""
    parts = re.findall(r"\d+", tag)
    return (1, tuple(int(p) for p in parts)) if parts and re.match(r"^v?\d+(\.\d+)*$", tag) else (0, ())


def plan_retention(tags, keep, protect=("latest",)):
    """Which tags a "keep the newest `keep`" rule deletes: newest by push time, never the
    protected names (latest) and never a tag that shares its image with a kept one."""
    keep = max(0, int(keep))
    ordered = sorted(tags, key=lambda t: (t.get("pushed") or "", _version_key(t["name"])), reverse=True)
    candidates = [t for t in ordered if t["name"] not in protect]
    kept = candidates[:keep]
    kept_digests = {
        t.get("digest") for t in kept + [t for t in tags if t["name"] in protect] if t.get("digest")
    }
    return [t for t in candidates[keep:] if not (t.get("digest") and t["digest"] in kept_digests)]


class DockerHub:
    can_create = True
    can_update = True

    def __init__(self, username, token, timeout=20):
        self.username, self.token, self.timeout = username, token, timeout
        self._jwt = None

    def _call(self, method, path, body=None, auth=True):
        headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if auth:
            headers["Authorization"] = "Bearer " + self._login()
        req = urllib.request.Request(HUB + path, data=data, method=method, headers=headers)  # noqa: S310 - fixed https host
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310 - fixed https host
                raw = r.read(MAX_ANSWER)
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as e:
            raw = e.read() or b""
            try:
                j = json.loads(raw)
                msg = (
                    j.get("message")
                    or j.get("detail")
                    or j.get("errinfo")
                    or raw[:200].decode("utf-8", "replace")
                )
            except ValueError:
                msg = raw[:200].decode("utf-8", "replace") or "HTTP %d" % e.code
            if e.code in (401, 403):
                msg = "Docker Hub refused this (%s). Check the token has Read, Write, Delete access." % (
                    msg or e.code
                )
            degraded(
                log,
                "Docker Hub %s %s (HTTP %s)" % (method, path.split("?")[0], e.code),
                HubError(e.code, str(msg)),
            )
            raise HubError(e.code, str(msg)) from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            degraded(log, "Docker Hub %s %s unreachable" % (method, path.split("?")[0]), e)
            raise HubError(0, "could not reach Docker Hub: %s" % getattr(e, "reason", e)) from None

    def _login(self):
        if self._jwt is None:
            out = self._call(
                "POST", "/v2/users/login", {"username": self.username, "password": self.token}, auth=False
            )
            self._jwt = out.get("token") or ""
            if not self._jwt:
                raise HubError(401, "Docker Hub did not accept these credentials")
        return self._jwt

    def _pages(self, path):
        out: list = []
        url = path
        for _ in range(50):
            page = self._call("GET", url)
            out += page.get("results") or []
            nxt = page.get("next")
            if not nxt:
                break
            u = urllib.parse.urlsplit(nxt)
            url = u.path + ("?" + u.query if u.query else "")
        return out

    def repositories(self):
        rows = self._pages("/v2/repositories/%s/?page_size=100" % urllib.parse.quote(self.username))
        return sorted(
            (
                {
                    "name": r.get("name", ""),
                    "private": bool(r.get("is_private")),
                    "pulls": int(r.get("pull_count") or 0),
                    "updated": r.get("last_updated") or "",
                    "description": r.get("description") or "",
                }
                for r in rows
            ),
            key=lambda r: r["name"],
        )

    def tags(self, repo):
        rows = self._pages("/v2/repositories/%s/%s/tags/?page_size=100" % (self.username, repo))
        out = []
        for t in rows:
            images = t.get("images") or []
            out.append(
                {
                    "name": t.get("name", ""),
                    "size": int(t.get("full_size") or sum(int(i.get("size") or 0) for i in images)),
                    "pushed": t.get("tag_last_pushed") or t.get("last_updated") or "",
                    "pulled": t.get("tag_last_pulled") or "",
                    "digest": t.get("digest") or (images[0].get("digest") if images else "") or "",
                    "archs": sorted({i.get("architecture", "") for i in images if i.get("architecture")}),
                }
            )
        return sorted(out, key=lambda t: (t["pushed"], _version_key(t["name"])), reverse=True)

    def delete_tag(self, repo, tag, force=False):
        self._call(
            "DELETE", "/v2/repositories/%s/%s/tags/%s/" % (self.username, repo, urllib.parse.quote(tag))
        )

    def delete_repository(self, repo):
        self._call("DELETE", "/v2/repositories/%s/%s/" % (self.username, repo))

    def create_repository(self, name, private=False, description=""):
        self._call(
            "POST",
            "/v2/repositories/",
            {
                "namespace": self.username,
                "name": name,
                "is_private": bool(private),
                "description": description[:100],
            },
        )

    def update_repository(self, repo, description=None, private=None):
        if description is not None:
            self._call(
                "PATCH", "/v2/repositories/%s/%s/" % (self.username, repo), {"description": description[:100]}
            )
        if private is not None:
            self._call(
                "POST",
                "/v2/repositories/%s/%s/privacy/" % (self.username, repo),
                {"is_private": bool(private)},
            )

    def check(self):
        self._login()
        return True


class MemoryHub:
    """In-memory stand-in (demo backend, tests)."""

    can_create = True
    can_update = True

    def __init__(self, username="demo"):
        self.username = username
        self.repos: dict = {}
        self.meta: dict = {}

    def seed(self):
        self.repos = {
            "opsdesk": [
                {
                    "name": n,
                    "size": 120_000_000,
                    "pushed": "2026-12-%02dT10:00:00Z" % d,
                    "pulled": "",
                    "digest": "sha256:%s" % n,
                    "archs": ["amd64"],
                }
                for n, d in (("3.0.26", 13), ("3.0.25", 12), ("3.0.24", 11), ("3.0.23", 10), ("3.0.22", 9))
            ]
            + [
                {
                    "name": "latest",
                    "size": 120_000_000,
                    "pushed": "2026-12-13T10:00:00Z",
                    "pulled": "",
                    "digest": "sha256:3.0.26",
                    "archs": ["amd64"],
                }
            ],
            "dashboard": [
                {
                    "name": "latest",
                    "size": 80_000_000,
                    "pushed": "2026-11-24T09:00:00Z",
                    "pulled": "",
                    "digest": "sha256:d1",
                    "archs": ["amd64"],
                }
            ],
        }
        return self

    def check(self):
        return True

    def repositories(self):
        return [
            {
                "name": n,
                "private": False,
                "pulls": 3,
                "updated": max((t["pushed"] for t in tags), default=""),
                "description": "",
            }
            for n, tags in sorted(self.repos.items())
        ]

    def tags(self, repo):
        if repo not in self.repos:
            raise HubError(404, "no such repository")
        return sorted(self.repos[repo], key=lambda t: (t["pushed"], _version_key(t["name"])), reverse=True)

    def delete_tag(self, repo, tag, force=False):
        before = len(self.repos.get(repo, []))
        self.repos[repo] = [t for t in self.repos.get(repo, []) if t["name"] != tag]
        if len(self.repos[repo]) == before:
            raise HubError(404, "no such tag")

    def delete_repository(self, repo):
        if self.repos.pop(repo, None) is None:
            raise HubError(404, "no such repository")

    def create_repository(self, name, private=False, description=""):
        if name in self.repos:
            raise HubError(409, "a repository with that name already exists")
        self.repos[name] = []
        self.meta[name] = {"private": bool(private), "description": description}

    def update_repository(self, repo, description=None, private=None):
        if repo not in self.repos:
            raise HubError(404, "no such repository")
        m = self.meta.setdefault(repo, {"private": False, "description": ""})
        if description is not None:
            m["description"] = description
        if private is not None:
            m["private"] = bool(private)


# ---------------------------------------------------------------- any OCI / Docker v2 registry
MANIFEST_TYPES = ", ".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
)


def _same_site(a: str, b: str) -> bool:
    """The same host, or two names under one domain (registry.example.com, auth.example.com)."""
    if a == b or a[-1:].isdigit() or b[-1:].isdigit():
        return a == b  # an IP address must match exactly
    return any("." in p for p in {a, a.partition(".")[2]} & {b, b.partition(".")[2]})


class Registry:
    """A private registry speaking the Docker Registry HTTP API v2 (Gitea, Harbor, GHCR,
    registry:2...). Auth: Basic, or the Bearer token challenge most registries use.
    Repositories exist once something is pushed; deleting needs the registry to allow it."""

    can_create = False
    can_update = False

    def __init__(self, url, username="", token="", timeout=20, extra_repos=()):
        u = urllib.parse.urlsplit(url.rstrip("/") if "://" in url else "https://" + url.rstrip("/"))
        if u.scheme not in ("http", "https") or not u.netloc:
            raise ValueError("The registry address must look like https://registry.example.com")
        self.base = "%s://%s" % (u.scheme, u.netloc)
        self.username, self.token, self.timeout = username, token, timeout
        self.extra_repos = [r for r in extra_repos if r]
        self._bearer: dict[str, str] = {}

    def _basic(self):
        import base64

        return "Basic " + base64.b64encode(("%s:%s" % (self.username, self.token)).encode()).decode()

    def _token_for(self, challenge, scope):
        params = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        realm = params.pop("realm", "")
        if not realm.startswith(("https://", "http://")):
            raise HubError(401, "the registry asked for an unsupported login")
        here, there = urllib.parse.urlsplit(self.base), urllib.parse.urlsplit(realm)
        if there.scheme != "https" and here.scheme == "https":
            raise HubError(401, "the registry asked for a login without encryption")
        if self.username and not _same_site(here.hostname or "", there.hostname or ""):
            raise HubError(
                401, "the registry wants the login sent to %s, which is not its own" % there.hostname
            )
        if scope:
            params["scope"] = scope
        token_url = realm + "?" + urllib.parse.urlencode(params)
        hdrs = {"Accept": "application/json", "User-Agent": USER_AGENT}
        req = urllib.request.Request(token_url, headers=hdrs)  # noqa: S310 - http(s) realm only
        if self.username:
            req.add_unredirected_header("Authorization", self._basic())
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310 - realm from the registry
                out = json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            log.warning("registry token request to %s: HTTP %s", urllib.parse.urlparse(realm).netloc, e.code)
            raise HubError(e.code, "the registry refused these credentials") from None
        return out.get("token") or out.get("access_token") or ""

    def _call(self, method, path, scope="", accept="application/json", want_headers=False):
        url = self.base + path
        headers = {"Accept": accept, "User-Agent": USER_AGENT}
        auth_value = None
        if scope in self._bearer:
            auth_value = "Bearer " + self._bearer[scope]
        elif self.username:
            auth_value = self._basic()
        for attempt in (1, 2):
            req = urllib.request.Request(url, method=method, headers=headers)  # noqa: S310 - admin-given URL
            if auth_value:
                req.add_unredirected_header("Authorization", auth_value)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310 - admin-given URL
                    raw = r.read(MAX_ANSWER)
                    body = (
                        json.loads(raw)
                        if raw.strip() and "json" in (r.headers.get("Content-Type") or "json")
                        else {}
                    )
                    return (body, dict(r.headers)) if want_headers else body
            except urllib.error.HTTPError as e:
                chal = e.headers.get("WWW-Authenticate") or ""
                if e.code == 401 and attempt == 1 and chal.lower().startswith("bearer"):
                    self._bearer[scope] = self._token_for(chal, scope)
                    auth_value = "Bearer " + self._bearer[scope]
                    continue
                raw = e.read(MAX_ANSWER) or b""
                try:
                    errs = json.loads(raw).get("errors") or []
                    msg = (
                        "; ".join("%s: %s" % (x.get("code", ""), x.get("message", "")) for x in errs)
                        or "HTTP %d" % e.code
                    )
                except ValueError:
                    msg = raw[:200].decode("utf-8", "replace") or "HTTP %d" % e.code
                if e.code == 405 and method == "DELETE":
                    msg = "this registry doesn't allow deleting"
                    msg += " (for registry:2 set REGISTRY_STORAGE_DELETE_ENABLED=true)"
                if e.code != 404:  # a missing manifest or tag is often a probe
                    degraded(
                        log,
                        "registry %s %s %s (HTTP %s)" % (self.base, method, path.split("?")[0], e.code),
                        HubError(e.code, msg),
                    )
                raise HubError(e.code, msg) from None
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                degraded(log, "registry %s unreachable" % self.base, e)
                raise HubError(0, "could not reach %s: %s" % (self.base, getattr(e, "reason", e))) from None
        raise HubError(401, "the registry refused these credentials")

    def check(self):
        self._call("GET", "/v2/")
        return True

    def repositories(self):
        names = set(self.extra_repos)
        try:
            names |= set(
                self._call("GET", "/v2/_catalog?n=1000", scope="registry:catalog:*").get("repositories") or []
            )
        except HubError as e:
            if not self.extra_repos:
                raise HubError(
                    e.status, "this registry doesn't list its repositories (%s): add their names by hand" % e
                ) from None
        return [
            {"name": n, "private": True, "pulls": 0, "updated": "", "description": ""} for n in sorted(names)
        ]

    def _scope(self, repo, actions="pull"):
        return "repository:%s:%s" % (repo, actions)

    def tags(self, repo):
        names = self._call("GET", "/v2/%s/tags/list" % repo, scope=self._scope(repo)).get("tags") or []
        out = []
        for name in names[:200]:
            try:
                man, hdr = self._call(
                    "GET",
                    "/v2/%s/manifests/%s" % (repo, urllib.parse.quote(name)),
                    scope=self._scope(repo),
                    accept=MANIFEST_TYPES,
                    want_headers=True,
                )
            except HubError:
                man, hdr = {}, {}
            size = sum(int(x.get("size") or 0) for x in (man.get("layers") or [])) + int(
                (man.get("config") or {}).get("size") or 0
            )
            archs = sorted(
                {(m.get("platform") or {}).get("architecture", "") for m in man.get("manifests") or []} - {""}
            )
            out.append(
                {
                    "name": name,
                    "size": size,
                    "pushed": "",
                    "pulled": "",
                    "digest": {k.lower(): v for k, v in hdr.items()}.get("docker-content-digest", ""),
                    "archs": archs,
                }
            )
        return sorted(out, key=lambda t: _version_key(t["name"]), reverse=True)

    def delete_tag(self, repo, tag, force=False):
        """Registries delete images, not tags: every tag on the same image goes with it, so
        that needs force=True (the page says which tags first)."""
        if not force:
            tags = self.tags(repo)
            mine = next((t["digest"] for t in tags if t["name"] == tag), "")
            others = [t["name"] for t in tags if mine and t["digest"] == mine and t["name"] != tag]
            if others:
                raise HubError(
                    409,
                    "%s is the same image as %s: deleting removes those tags too" % (tag, ", ".join(others)),
                )
        scope = self._scope(repo, "pull,push,delete")
        _, hdr = self._call(
            "HEAD",
            "/v2/%s/manifests/%s" % (repo, urllib.parse.quote(tag)),
            scope=scope,
            accept=MANIFEST_TYPES,
            want_headers=True,
        )
        digest = {k.lower(): v for k, v in hdr.items()}.get("docker-content-digest", "")
        if not digest:
            raise HubError(400, "the registry didn't give the image digest for %s" % tag)
        self._call("DELETE", "/v2/%s/manifests/%s" % (repo, digest), scope=scope)

    def delete_repository(self, repo):
        seen = set()
        for t in self.tags(repo):
            if t["digest"] in seen:
                continue
            seen.add(t["digest"])
            self.delete_tag(repo, t["name"], force=True)

    def create_repository(self, name, private=False, description=""):
        raise HubError(400, "on this registry a repository appears when you push the first image to it")

    def update_repository(self, repo, description=None, private=None):
        raise HubError(400, "this registry has no repository settings to change")
