"""Files on this server: a folder the admin chose (Flask-free).

Everything is confined to one root (OPSDESK_VPN_FILES, default `files` in the state folder). Paths
are relative to it; `..` and symlinks that lead outside it are refused.
"""

import os
import shutil
from dataclasses import dataclass
from typing import Any

from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation


def root_dir(container: Any) -> str:
    configured = (os.environ.get("OPSDESK_VPN_FILES") or "").strip()
    root = configured or container.config.path("files")
    os.makedirs(root, exist_ok=True)
    return os.path.realpath(root)


def resolve(
    container: Any, rel: str, *, must_exist: bool = True, follow_last: bool = True
) -> tuple[str, str]:
    """(root, absolute path) for a path relative to the root; refuses anything that escapes it.
    With follow_last=False the final segment is not dereferenced, so rename/delete act on a symlink
    itself rather than its target."""
    root = root_dir(container)
    rel = (rel or "").strip().strip("/")
    if "\x00" in rel or "\n" in rel or "\r" in rel:
        raise CoreError("invalid_input", "That path is not valid.", status=400)
    if not rel:
        full = root
    elif follow_last:
        full = os.path.realpath(os.path.join(root, rel))
    else:
        parts = [p for p in rel.split("/") if p]
        if any(p in (".", "..") for p in parts):
            raise CoreError("invalid_input", "That path is not valid.", status=400)
        parent = os.path.realpath(os.path.join(root, *parts[:-1])) if len(parts) > 1 else root
        if parent != root and not parent.startswith(root + os.sep):
            raise CoreError("invalid_input", "That path is outside the files folder.", status=400)
        full = os.path.join(parent, parts[-1])
    if full != root and not full.startswith(root + os.sep):
        raise CoreError("invalid_input", "That path is outside the files folder.", status=400)
    if must_exist and not os.path.lexists(full):
        raise CoreError("not_found", "Not found.", status=404)
    return root, full


def rel_of(root: str, full: str) -> str:
    return "" if full == root else os.path.relpath(full, root).replace(os.sep, "/")


def entry(root: str, folder: str, name: str) -> dict[str, Any]:
    p = os.path.join(folder, name)
    try:
        st = os.stat(p)
    except OSError:
        st = os.lstat(p)
    kind = "dir" if os.path.isdir(p) else "file" if os.path.isfile(p) else "other"
    if os.path.islink(p) and not os.path.realpath(p).startswith(root + os.sep):
        kind = "other"  # a link out of the folder: listed, never followed
    return {
        "name": name,
        "path": rel_of(root, p),
        "kind": kind,
        "size": int(st.st_size) if kind == "file" else 0,
        "modified": int(st.st_mtime),
    }


def clean_name(name: str) -> str:
    name = (name or "").strip()
    if not name or name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
        raise CoreError("invalid_input", "Use a plain file or folder name.", status=400)
    return name


@dataclass(frozen=True)
class BrowseInput:
    path: str = ""


@dataclass(frozen=True)
class BrowseResult:
    path: str
    entries: list[dict[str, Any]]
    crumbs: list[dict[str, str]]
    root: str


@operation(
    "local.browse",
    mode="read",
    summary="List a folder under the server's files folder.",
    input_type=BrowseInput,
    output_type=BrowseResult,
    errors=("not_found", "invalid_input"),
)
def browse(ctx: OpContext, inp: BrowseInput) -> BrowseResult:
    root, full = resolve(ctx.container, inp.path)
    if not os.path.isdir(full):
        raise CoreError("invalid_input", "That is not a folder.", status=400)
    entries = []
    for name in os.listdir(full):
        try:
            entries.append(entry(root, full, name))
        except OSError:
            continue
    entries.sort(key=lambda e: (e["kind"] != "dir", e["name"].lower()))
    rel = rel_of(root, full)
    crumbs: list[dict[str, str]] = []
    acc = ""
    for part in [p for p in rel.split("/") if p]:
        acc = acc + "/" + part if acc else part
        crumbs.append({"name": part, "path": acc})
    return BrowseResult(path=rel, entries=entries, crumbs=crumbs, root=root)


@dataclass(frozen=True)
class MkdirInput:
    path: str  # parent folder
    name: str


@dataclass(frozen=True)
class PathResult:
    path: str


@operation(
    "local.mkdir",
    mode="write",
    summary="Create a folder under the server's files folder.",
    input_type=MkdirInput,
    output_type=PathResult,
    errors=("not_found", "invalid_input", "exists"),
)
def mkdir(ctx: OpContext, inp: MkdirInput) -> PathResult:
    root, parent = resolve(ctx.container, inp.path)
    target = os.path.join(rel_of(root, parent), clean_name(inp.name))
    _, full = resolve(ctx.container, target, must_exist=False)
    if os.path.lexists(full):
        raise CoreError("exists", "%s already exists." % inp.name, status=409)
    os.mkdir(full)
    ctx.log_action("local_mkdir", path=rel_of(root, full))
    return PathResult(path=rel_of(root, full))


@dataclass(frozen=True)
class RenameInput:
    path: str
    new_path: str  # the full new relative path (a rename or a move)
    overwrite: bool = False


@operation(
    "local.rename",
    mode="write",
    summary="Rename or move a file or folder inside the server's files folder.",
    input_type=RenameInput,
    output_type=PathResult,
    errors=("not_found", "invalid_input", "exists"),
)
def rename(ctx: OpContext, inp: RenameInput) -> PathResult:
    root, src = resolve(ctx.container, inp.path, follow_last=False)
    _, dst = resolve(ctx.container, inp.new_path, must_exist=False, follow_last=False)
    if src == root or dst == root:
        raise CoreError("invalid_input", "The files folder itself cannot be moved.", status=400)
    if dst == src or dst.startswith(src + os.sep):
        raise CoreError(
            "invalid_input", "The new location must be different from the current one.", status=400
        )
    if os.path.lexists(dst) and (not inp.overwrite or (not os.path.islink(dst) and os.path.isdir(dst))):
        raise CoreError("exists", "%s already exists there." % os.path.basename(dst), status=409)
    if not os.path.isdir(os.path.dirname(dst)):
        raise CoreError("not_found", "The destination folder does not exist.", status=404)
    os.replace(src, dst)
    ctx.log_action("local_rename", source=rel_of(root, src), dest=rel_of(root, dst))
    return PathResult(path=rel_of(root, dst))


@dataclass(frozen=True)
class DeleteInput:
    path: str
    confirm: str = ""


@dataclass(frozen=True)
class DeleteResult:
    path: str
    deleted: int


@operation(
    "local.delete",
    mode="write",
    summary="Delete a file or folder in the server's files folder after typed confirmation.",
    input_type=DeleteInput,
    output_type=DeleteResult,
    errors=("not_found", "invalid_input", "confirmation_mismatch"),
)
def delete(ctx: OpContext, inp: DeleteInput) -> DeleteResult:
    root, full = resolve(ctx.container, inp.path, follow_last=False)
    if full == root:
        raise CoreError("invalid_input", "The files folder itself cannot be deleted.", status=400)
    if (inp.confirm or "") != os.path.basename(full):
        raise CoreError("confirmation_mismatch", "Type the file or folder name to confirm.", status=400)
    n = 1
    if not os.path.islink(full) and os.path.isdir(full):
        n = sum(len(d) + len(f) for _, d, f in os.walk(full)) + 1
        shutil.rmtree(full)
    else:
        os.remove(full)
    ctx.log_action("local_delete", path=rel_of(root, full), deleted=n)
    return DeleteResult(path=rel_of(root, full), deleted=n)
