"""Container registry: Docker Hub or any private registry (Docker Registry API v2), Flask-free.

Paste a username and access token (Docker Hub), or a registry address plus credentials, and
manage repositories and tags: create / edit (Docker Hub), list, delete tags, clean up old tags
("keep the newest N"), delete repositories. Credentials live in a root-only JSON file in the state
directory and are never returned or logged."""

import contextlib
import json
import logging
import os
import re
import secrets
import tempfile
import threading
from dataclasses import dataclass
from typing import Any

from opsdesk import secretbox
from opsdesk.container import Container
from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.dockerhub import NAME_RE, TAG_RE, DockerHub, HubError, MemoryHub, Registry, plan_retention
from opsdesk.jsonstate import read_json

log = logging.getLogger(__name__)

_lock = threading.Lock()
_demo: dict[str, MemoryHub] = {}
REPO_RE = re.compile(r"^[a-z0-9]+(?:[._/-][a-z0-9]+)*$")


def _path(container: Container) -> str:
    return container.config.path("registry-connections.json")


def load_connections(container: Container) -> dict[str, dict[str, Any]]:
    data = read_json(_path(container), {}, log, "container registry connections", dict)
    for cid, conn in data.items():  # encrypted at rest (opsdesk.secretbox)
        if conn.get("token"):
            conn["token"] = secretbox.unseal_or_blank(
                conn["token"], "registry.%s.token" % cid, container.config.state
            )
    return data


def save_connections(container: Container, data: dict[str, dict[str, Any]]) -> None:
    path = _path(container)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    sealed = {
        cid: {
            **conn,
            "token": secretbox.seal(conn["token"], "registry.%s.token" % cid, container.config.state),
        }
        if conn.get("token")
        else conn
        for cid, conn in data.items()
    }
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=".registry-")
    try:
        with os.fdopen(fd, "w") as f:
            os.fchmod(f.fileno(), 0o600)
            json.dump(sealed, f, indent=1)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def ensure_connections(container: Container) -> dict[str, dict[str, Any]]:
    conns = load_connections(container)
    if container.config.backend == "fake" and not conns:
        conns = {
            "demo": {"kind": "hub", "name": "Docker Hub (demo)", "username": "demo", "token": "x"},
        }
        with _lock:
            save_connections(container, conns)
    return conns


def get_connection(container: Container, cid: str) -> dict[str, Any]:
    c = load_connections(container).get(cid)
    if not c:
        raise CoreError("not_found", "Registry connection not found.", status=404)
    return dict(c, id=cid)


def client(container: Container, conn: dict[str, Any]) -> Any:
    if container.config.backend == "fake":
        with _lock:
            if conn["id"] not in _demo:
                _demo[conn["id"]] = MemoryHub(conn.get("username") or "demo").seed()
            return _demo[conn["id"]]
    if conn.get("kind") == "hub":
        return DockerHub(conn["username"], conn["token"])
    return Registry(
        conn["url"], conn.get("username", ""), conn.get("token", ""), extra_repos=conn.get("repos") or []
    )


def safe_conn(conn: dict[str, Any]) -> dict[str, Any]:
    kind = str(conn.get("kind") or "hub")
    url = str(conn.get("url") or "")
    username = str(conn.get("username") or "")
    host = url.split("://", 1)[1] if "://" in url else url
    return {
        "id": str(conn.get("id") or ""),
        "kind": kind,
        "kind_label": "Docker Hub" if kind == "hub" else "private registry",
        "name": str(conn.get("name") or conn.get("id") or ""),
        "username": username,
        "url": url,
        "endpoint": "hub.docker.com" if kind == "hub" else host,
        "has_token": bool(conn.get("token")),
        "pull_prefix": (username + "/") if kind == "hub" else (host + "/"),
    }


def _repo_ok(repo: str) -> str:
    if not REPO_RE.match(repo or "") or ".." in repo:
        raise CoreError("not_found", "Repository not found.", status=404)
    return repo


def _tags_with_shared(tags: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_digest: dict[str, list[str]] = {}
    for t in tags:
        if t.get("digest"):
            by_digest.setdefault(str(t["digest"]), []).append(str(t["name"]))
    out = []
    for t in tags:
        row = dict(t)
        row["same_image"] = [n for n in by_digest.get(str(t.get("digest") or ""), []) if n != t.get("name")]
        out.append(row)
    return out


def _safe_repos(fn) -> list[dict[str, Any]]:
    try:
        return fn()
    except HubError:
        return []


# ---------------------------------------------------------------- reads
@dataclass(frozen=True)
class RegistryConnectionsInput:
    pass


@dataclass(frozen=True)
class RegistryConnectionsResult:
    connections: list[dict[str, Any]]


@operation(
    "registry.connections",
    mode="read",
    summary="List saved container registry connections without their tokens.",
    input_type=RegistryConnectionsInput,
    output_type=RegistryConnectionsResult,
)
def registry_connections(ctx: OpContext, _inp: RegistryConnectionsInput) -> RegistryConnectionsResult:
    conns = ensure_connections(ctx.container)
    rows = [safe_conn({**c, "id": k}) for k, c in conns.items()]
    rows.sort(key=lambda c: c["name"])
    return RegistryConnectionsResult(connections=rows)


@dataclass(frozen=True)
class RegistryConnInput:
    cid: str


@dataclass(frozen=True)
class RegistryConnResult:
    conn: dict[str, Any]
    repos: list[dict[str, Any]]
    error: str
    can_create: bool
    can_update: bool
    shared_deletes: bool
    totals: dict[str, Any]
    truncated: bool


@operation(
    "registry.conn",
    mode="read",
    summary="Read one registry connection's repositories, tags and totals (never its token).",
    input_type=RegistryConnInput,
    output_type=RegistryConnResult,
)
def registry_conn(ctx: OpContext, inp: RegistryConnInput) -> RegistryConnResult:
    container = ctx.container
    conn = get_connection(container, inp.cid)
    c = client(container, conn)
    repos: list[dict[str, Any]] = []
    error = ""
    try:
        repos = c.repositories()
        container.searchindex.remember("registry", inp.cid, [r["name"] for r in repos])
    except HubError as e:
        error = str(e)
    totals: dict[str, Any] = {"repos": len(repos), "tags": 0, "size": 0}
    rows = []
    for r in repos[:30]:  # each one is a question to the registry
        row = dict(r)
        try:
            row["tags"] = _tags_with_shared(c.tags(row["name"]))
        except HubError as e:
            row["tags"], row["tags_error"] = [], str(e)
        row["size"] = sum({t.get("digest") or t["name"]: t.get("size") or 0 for t in row["tags"]}.values())
        totals["tags"] += len(row["tags"])
        totals["size"] += row["size"]
        rows.append(row)
    return RegistryConnResult(
        conn=safe_conn(conn),
        repos=rows,
        error=error,
        can_create=bool(c.can_create),
        can_update=bool(c.can_update),
        shared_deletes=conn.get("kind") != "hub",
        totals=totals,
        truncated=len(repos) > 30,
    )


@dataclass(frozen=True)
class RegistryRepoInput:
    cid: str
    repo: str
    keep: str = ""


@dataclass(frozen=True)
class RegistryRepoResult:
    conn: dict[str, Any]
    repo: str
    info: dict[str, Any]
    tags: list[dict[str, Any]]
    error: str
    plan: list[dict[str, Any]] | None
    keep: str
    can_update: bool
    shared_deletes: bool


@operation(
    "registry.repo",
    mode="read",
    summary="Read one repository's tags and, given a keep count, the cleanup preview.",
    input_type=RegistryRepoInput,
    output_type=RegistryRepoResult,
)
def registry_repo(ctx: OpContext, inp: RegistryRepoInput) -> RegistryRepoResult:
    container = ctx.container
    conn = get_connection(container, inp.cid)
    repo = _repo_ok(inp.repo)
    c = client(container, conn)
    info = next(
        (r for r in _safe_repos(c.repositories) if r.get("name") == repo),
        {"name": repo, "private": True, "description": "", "pulls": 0, "updated": ""},
    )
    tags: list[dict[str, Any]] = []
    error = ""
    try:
        tags = _tags_with_shared(c.tags(repo))
    except HubError as e:
        error = str(e)
    keep = inp.keep or ""
    plan = plan_retention(tags, int(keep)) if keep.isdigit() else None
    return RegistryRepoResult(
        conn=safe_conn(conn),
        repo=repo,
        info=dict(info),
        tags=tags,
        error=error,
        plan=plan,
        keep=keep,
        can_update=bool(c.can_update),
        shared_deletes=conn.get("kind") != "hub",
    )


# ---------------------------------------------------------------- writes
@dataclass(frozen=True)
class RegistryConnectInput:
    url: str = ""
    username: str = ""
    token: str = ""
    kind: str = ""


@dataclass(frozen=True)
class RegistryConnectResult:
    cid: str
    name: str
    kind: str


@operation(
    "registry.connect",
    mode="write",
    summary="Test the registry credentials and save the connection.",
    input_type=RegistryConnectInput,
    output_type=RegistryConnectResult,
    errors=("invalid_input", "connect_failed"),
)
def registry_connect(ctx: OpContext, inp: RegistryConnectInput) -> RegistryConnectResult:
    container = ctx.container
    kind = inp.kind or ("registry" if (inp.url or "").strip() else "hub")
    user = (inp.username or "").strip()
    token = (inp.token or "").strip()
    if kind == "hub":
        if not NAME_RE.match(user.lower()) or not token:
            raise CoreError(
                "invalid_input", "Paste your Docker Hub username and an access token.", status=400
            )
        conn: dict[str, Any] = {
            "kind": "hub",
            "name": "Docker Hub · %s" % user,
            "username": user.lower(),
            "token": token,
        }
    else:
        url = (inp.url or "").strip().rstrip("/")
        try:
            Registry(url)
        except ValueError as e:
            raise CoreError("invalid_input", str(e), status=400) from e
        url = url if "://" in url else "https://" + url
        conn = {
            "kind": "registry",
            "name": url.split("://", 1)[1],
            "url": url,
            "username": user,
            "token": token,
            "repos": [],
        }
    cid = "r-" + secrets.token_hex(4)
    try:
        client(container, dict(conn, id=cid)).check()
    except (HubError, ValueError) as e:
        ctx.log_action("registry_connect", result="error: %s" % e, kind=kind)
        raise CoreError("connect_failed", "Could not sign in: %s" % e, status=400) from e
    with _lock:
        data = load_connections(container)
        data[cid] = conn
        save_connections(container, data)
    ctx.log_action("registry_connect", kind=kind, name=conn["name"])
    return RegistryConnectResult(cid=cid, name=str(conn["name"]), kind=kind)


@dataclass(frozen=True)
class RegistryForgetInput:
    cid: str


@dataclass(frozen=True)
class RegistryForgetResult:
    cid: str
    name: str


@operation(
    "registry.forget",
    mode="write",
    summary="Remove a registry connection from OpsDesk without changing the registry.",
    input_type=RegistryForgetInput,
    output_type=RegistryForgetResult,
    errors=("not_found",),
)
def registry_forget(ctx: OpContext, inp: RegistryForgetInput) -> RegistryForgetResult:
    container = ctx.container
    conn = get_connection(container, inp.cid)
    with _lock:
        data = load_connections(container)
        data.pop(inp.cid, None)
        save_connections(container, data)
    _demo.pop(inp.cid, None)
    ctx.log_action("registry_forget", name=conn["name"])
    return RegistryForgetResult(cid=inp.cid, name=str(conn.get("name") or inp.cid))


@dataclass(frozen=True)
class RegistryRepoCreateInput:
    cid: str
    name: str
    description: str = ""
    private: bool = False


@dataclass(frozen=True)
class RegistryRepoCreateResult:
    cid: str
    repo: str
    created: bool


@operation(
    "registry.repo_create",
    mode="write",
    summary="Create a Docker Hub repository or remember a registry repository name.",
    input_type=RegistryRepoCreateInput,
    output_type=RegistryRepoCreateResult,
    errors=("not_found", "invalid_name", "repo_failed"),
)
def registry_repo_create(ctx: OpContext, inp: RegistryRepoCreateInput) -> RegistryRepoCreateResult:
    container = ctx.container
    conn = get_connection(container, inp.cid)
    name = (inp.name or "").strip().lower()
    if not REPO_RE.match(name):
        raise CoreError(
            "invalid_name",
            "Repository names are lowercase letters, digits, dots, dashes and slashes.",
            status=400,
        )
    c = client(container, conn)
    if not c.can_create:
        with _lock:
            data = load_connections(container)
            repos = data[inp.cid].setdefault("repos", [])
            if name not in repos:
                repos.append(name)
            save_connections(container, data)
        ctx.log_action("registry_repo_add", repo=name, conn=conn["name"])
        return RegistryRepoCreateResult(cid=inp.cid, repo=name, created=False)
    try:
        c.create_repository(name, bool(inp.private), (inp.description or "").strip())
    except HubError as e:
        raise CoreError("repo_failed", "Could not create %s: %s" % (name, e), status=400) from e
    ctx.log_action("registry_repo_create", repo=name, conn=conn["name"])
    return RegistryRepoCreateResult(cid=inp.cid, repo=name, created=True)


@dataclass(frozen=True)
class RegistryTagDeleteInput:
    cid: str
    repo: str
    tag: str
    force: bool = False


@dataclass(frozen=True)
class RegistryTagResult:
    cid: str
    repo: str
    tag: str


@operation(
    "registry.tag_delete",
    mode="write",
    summary="Delete one tag from a repository (force deletes a shared image's tags).",
    input_type=RegistryTagDeleteInput,
    output_type=RegistryTagResult,
    errors=("not_found", "invalid_tag", "delete_failed"),
)
def registry_tag_delete(ctx: OpContext, inp: RegistryTagDeleteInput) -> RegistryTagResult:
    container = ctx.container
    conn = get_connection(container, inp.cid)
    repo = _repo_ok(inp.repo)
    if not TAG_RE.match(inp.tag or ""):
        raise CoreError("invalid_tag", "Not a tag.", status=400)
    try:
        client(container, conn).delete_tag(repo, inp.tag, force=bool(inp.force))
    except HubError as e:
        raise CoreError("delete_failed", "Could not delete %s: %s" % (inp.tag, e), status=400) from e
    ctx.log_action("registry_tag_delete", repo=repo, tag=inp.tag, conn=conn["name"])
    return RegistryTagResult(cid=inp.cid, repo=repo, tag=inp.tag)


@dataclass(frozen=True)
class RegistryCleanupInput:
    cid: str
    repo: str
    keep: str


@dataclass(frozen=True)
class RegistryCleanupResult:
    cid: str
    repo: str
    keep: int
    deleted: int


@operation(
    "registry.cleanup",
    mode="write",
    summary="Delete a repository's old tags, keeping the newest N and latest.",
    input_type=RegistryCleanupInput,
    output_type=RegistryCleanupResult,
    errors=("not_found", "invalid_keep", "cleanup_failed"),
)
def registry_cleanup(ctx: OpContext, inp: RegistryCleanupInput) -> RegistryCleanupResult:
    container = ctx.container
    conn = get_connection(container, inp.cid)
    repo = _repo_ok(inp.repo)
    keep = inp.keep or ""
    if not keep.isdigit() or int(keep) > 1000:
        raise CoreError("invalid_keep", "Keep must be a number.", status=400)
    keep_n = int(keep)
    c = client(container, conn)
    done_n = 0
    try:
        doomed = plan_retention(c.tags(repo), keep_n)
        seen = set()
        for t in doomed:
            if conn.get("kind") != "hub" and t.get("digest") and t["digest"] in seen:
                done_n += 1
                continue
            c.delete_tag(repo, t["name"], force=True)
            seen.add(t.get("digest"))
            done_n += 1
    except HubError as e:
        ctx.log_action("registry_cleanup", result="error: %s" % e, repo=repo, keep=keep, conn=conn["name"])
        raise CoreError("cleanup_failed", "Stopped after %d: %s" % (done_n, e), status=400) from e
    ctx.log_action("registry_cleanup", repo=repo, keep=keep, deleted=done_n, conn=conn["name"])
    return RegistryCleanupResult(cid=inp.cid, repo=repo, keep=keep_n, deleted=done_n)


@dataclass(frozen=True)
class RegistryRepoUpdateInput:
    cid: str
    repo: str
    description: str = ""
    private: bool = False


@dataclass(frozen=True)
class RegistryRepoUpdateResult:
    cid: str
    repo: str


@operation(
    "registry.repo_update",
    mode="write",
    summary="Save a Docker Hub repository's description and privacy.",
    input_type=RegistryRepoUpdateInput,
    output_type=RegistryRepoUpdateResult,
    errors=("not_found", "update_failed"),
)
def registry_repo_update(ctx: OpContext, inp: RegistryRepoUpdateInput) -> RegistryRepoUpdateResult:
    container = ctx.container
    conn = get_connection(container, inp.cid)
    repo = _repo_ok(inp.repo)
    try:
        client(container, conn).update_repository(
            repo, description=(inp.description or "").strip(), private=bool(inp.private)
        )
    except HubError as e:
        raise CoreError("update_failed", "Could not save: %s" % e, status=400) from e
    ctx.log_action("registry_repo_update", repo=repo, conn=conn["name"])
    return RegistryRepoUpdateResult(cid=inp.cid, repo=repo)


@dataclass(frozen=True)
class RegistryRepoDeleteInput:
    cid: str
    repo: str
    confirm: str


@dataclass(frozen=True)
class RegistryRepoDeleteResult:
    cid: str
    repo: str


@operation(
    "registry.repo_delete",
    mode="write",
    summary="Delete a repository and every tag in it after typed confirmation.",
    input_type=RegistryRepoDeleteInput,
    output_type=RegistryRepoDeleteResult,
    errors=("not_found", "confirmation_mismatch", "delete_failed"),
)
def registry_repo_delete(ctx: OpContext, inp: RegistryRepoDeleteInput) -> RegistryRepoDeleteResult:
    container = ctx.container
    conn = get_connection(container, inp.cid)
    repo = _repo_ok(inp.repo)
    if (inp.confirm or "") != repo:
        raise CoreError("confirmation_mismatch", "Type the repository name exactly to delete it.", status=400)
    try:
        client(container, conn).delete_repository(repo)
    except HubError as e:
        raise CoreError("delete_failed", "Could not delete %s: %s" % (repo, e), status=400) from e
    with _lock:
        data = load_connections(container)
        if repo in (data.get(inp.cid, {}).get("repos") or []):
            data[inp.cid]["repos"].remove(repo)
            save_connections(container, data)
    ctx.log_action("registry_repo_delete", repo=repo, conn=conn["name"])
    return RegistryRepoDeleteResult(cid=inp.cid, repo=repo)
