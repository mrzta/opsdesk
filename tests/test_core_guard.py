"""Architecture boundary, registry/docs drift, and Flask-free core tests."""

import ast
import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

from opsdesk.core import CoreError, OpContext, describe_all, execute
from opsdesk.core.clients import (
    AddClientInput,
    BulkClientsInput,
    ClientNameInput,
    EnableClientInput,
    ExportCsvInput,
    RemoveClientInput,
    SetDetailsInput,
)
from opsdesk.services.cache import _cache, cached

ROOT = Path(__file__).resolve().parent.parent

_FORBIDDEN_WEB_MODULES = (
    "opsdesk.helper",
    "opsdesk.adapters.helper",
    "opsdesk.services.helper_client",
    "opsdesk.history",
    "opsdesk.ai.store",
)
_FORBIDDEN_WEB_PREFIXES = tuple(m + "." for m in _FORBIDDEN_WEB_MODULES)

# Permanent wiring exception: app startup builds the Container with concrete helper adapters.
WIRING_ALLOWLIST: dict[str, str] = {
    "opsdesk/web/factory.py": "wires helper adapters into Container at app startup",
}

# Temporary allow-list of web modules that still touch helper/stores directly. Every area has
# moved to opsdesk.core, so it stays empty: new code goes through core operations.
TEMPORARY_ALLOWLIST: dict[str, str] = {}


def _is_forbidden_web_module(mod: str) -> bool:
    if not mod:
        return False
    if mod in _FORBIDDEN_WEB_MODULES or mod.startswith(_FORBIDDEN_WEB_PREFIXES):
        return True
    parts = mod.split(".")
    return len(parts) >= 2 and parts[0] == "opsdesk" and parts[1].endswith("_store")


def _web_bypass_violations(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: list[str] = []
    for stmt in tree.body:
        if isinstance(stmt, ast.FunctionDef) and stmt.name in ("helper", "helper_json"):
            found.append("defines %s()" % stmt.name)
        if isinstance(stmt, ast.ClassDef) and stmt.name == "RateTracker":
            found.append("defines RateTracker (live rates belong to opsdesk.core.rates)")
        if isinstance(stmt, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "RATES" for t in stmt.targets
        ):
            found.append("defines RATES (live rates belong to opsdesk.core.rates)")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if _is_forbidden_web_module(alias.name):
                    found.append("import %s" % alias.name)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if _is_forbidden_web_module(base):
                found.append("from %s import ..." % base)
                continue
            for alias in node.names:
                if base in ("opsdesk", "opsdesk.adapters", "opsdesk.services", "opsdesk.ai"):
                    target = "%s.%s" % (base, alias.name)
                    if _is_forbidden_web_module(target):
                        found.append("from %s import %s" % (base, alias.name))
                elif base == "opsdesk.web.stores" and alias.name == "history_store":
                    found.append("from opsdesk.web.stores import history_store")
                elif base == "opsdesk.web.ctx" and alias.name in ("helper", "helper_json"):
                    found.append("from opsdesk.web.ctx import %s" % alias.name)
    return found


def _is_forbidden_core_module(mod: str) -> bool:
    return mod in ("flask", "opsdesk.web") or mod.startswith(("flask.", "opsdesk.web."))


def _core_web_imports(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if _is_forbidden_core_module(alias.name):
                    found.append("import %s" % alias.name)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if _is_forbidden_core_module(base):
                found.append("from %s import ..." % base)
                continue
            if base == "opsdesk":
                for alias in node.names:
                    if alias.name == "web":
                        found.append("from opsdesk import web")
    return found


def _load_gen_docs_module() -> Any:
    path = ROOT / "scripts" / "gen-core-docs.py"
    spec = importlib.util.spec_from_file_location("gen_core_docs", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_web_layer_does_not_bypass_core() -> None:
    web_dir = ROOT / "opsdesk" / "web"
    core_dir = ROOT / "opsdesk" / "core"
    unexpected: dict[str, list[str]] = {}
    seen_violations: set[str] = set()
    for path in sorted(web_dir.rglob("*.py")):
        rel = path.relative_to(ROOT).as_posix()
        hits = _web_bypass_violations(path)
        if not hits:
            continue
        seen_violations.add(rel)
        if rel not in WIRING_ALLOWLIST and rel not in TEMPORARY_ALLOWLIST:
            unexpected[rel] = hits

    if unexpected:
        lines = ["  %s: %s" % (rel, ", ".join(hits)) for rel, hits in sorted(unexpected.items())]
        pytest.fail("Web modules bypassing opsdesk.core:\n" + "\n".join(lines))

    stale = sorted(rel for rel in TEMPORARY_ALLOWLIST if rel not in seen_violations)
    assert not stale, "Remove converted files from TEMPORARY_ALLOWLIST: %s" % ", ".join(stale)

    core_files = sorted(core_dir.rglob("*.py"))
    assert core_files, "opsdesk/core/ has no Python modules"
    core_hits = {p.relative_to(ROOT).as_posix(): h for p in core_files if (h := _core_web_imports(p))}
    assert not core_hits, "opsdesk/core/ must stay Flask-free and web-free: %s" % core_hits


def test_core_registry_is_data_and_docs_match() -> None:
    ops = describe_all()
    assert ops, "expected registered core operations"
    encoded = json.dumps(ops)
    assert json.loads(encoded) == ops

    seen_ids: set[str] = set()
    for op in ops:
        op_id = op["id"]
        assert isinstance(op_id, str) and "." in op_id
        assert op_id not in seen_ids
        seen_ids.add(op_id)
        assert op["mode"] in ("read", "write")
        assert isinstance(op["summary"], str) and op["summary"].strip()
        assert isinstance(op["inputs"], list)
        for field in op["inputs"]:
            assert isinstance(field["name"], str) and field["name"]
            assert isinstance(field["type"], str) and field["type"]
            assert isinstance(field["required"], bool)
        assert isinstance(op["outputs"], list)
        for field in op["outputs"]:
            assert isinstance(field["name"], str) and field["name"]
            assert isinstance(field["type"], str) and field["type"]
        assert isinstance(op["errors"], list)
        assert all(isinstance(code, str) and code for code in op["errors"])

    gen = _load_gen_docs_module()
    core_doc = (ROOT / "docs" / "CORE.md").read_text(encoding="utf-8")
    expected = gen.update_markdown(core_doc, gen.render_table(ops))
    assert core_doc == expected, "docs/CORE.md is out of date; run: uv run python scripts/gen-core-docs.py"


def test_core_clients_operations_work_without_flask(app_mod: Any, fake: Any) -> None:
    ctx = OpContext(app_mod.container, actor="token-win", ip="10.8.0.5")

    added = execute(
        "clients.add",
        ctx,
        AddClientInput(name="laptop", profile="split", expiry="7d", create_invite=True),
    )
    assert added.name == "laptop"
    assert added.profile == "split"
    assert added.expires > 0
    assert added.invite_token
    assert ("add", "laptop", "split") in fake.calls

    fake.clients.append(
        {"name": "laptop", "pubkey": "PUB3", "created": 1_700_000_200, "ip": "10.8.0.4", "enabled": True}
    )

    cached("client:laptop", lambda: {"stale": True}, ttl=60)
    assert "client:laptop" in _cache
    details = execute("clients.set_details", ctx, SetDetailsInput(name="laptop", note="Work", owner="Alice"))
    assert details.note == "Work"
    assert details.owner == "Alice"
    assert "client:laptop" not in _cache

    exported = execute("clients.export_csv", ctx, ExportCsvInput(names=("laptop",)))
    assert exported.count == 1
    assert "laptop,10.8.0.4," in exported.csv_text
    assert "Alice" in exported.csv_text
    assert "Work" in exported.csv_text

    disabled = execute("clients.disable", ctx, ClientNameInput(name="laptop"))
    assert disabled.action == "disable"
    assert ("off", "laptop") in fake.calls
    assert app_mod.container.invites.for_client("laptop") is None

    now = int(app_mod.container.clock.time())
    app_mod.container.clientmeta.set_expiry("laptop", now - 60)
    with pytest.raises(CoreError) as expired_err:
        execute("clients.enable", ctx, EnableClientInput(name="laptop"))
    assert expired_err.value.code == "expired"
    assert expired_err.value.status == 400

    enabled = execute("clients.enable", ctx, EnableClientInput(name="laptop", expiry="30d"))
    assert enabled.action == "enable"
    assert enabled.expires > now
    assert ("on", "laptop") in fake.calls

    with pytest.raises(CoreError) as mismatch_err:
        execute("clients.remove", ctx, RemoveClientInput(name="laptop", confirm="other"))
    assert mismatch_err.value.code == "confirmation_mismatch"

    # A removed device is not a managed server any more, one at a time or in bulk.
    store = app_mod.container.patching.store
    store.add_app_host("laptop", "10.8.0.4")
    app_mod.container.app_tokens.create("PC laptop", 365, "manage", "laptop")  # goes with the device
    bulk = execute("clients.bulk", ctx, BulkClientsInput(action="remove", names=("laptop",), confirm="1"))
    assert bulk.results[0]["ok"] and store.host_by_address("10.8.0.4") is None
    assert not app_mod.container.app_tokens.listing()
    store.add_app_host("laptop", "10.8.0.4")
    removed = execute("clients.remove", ctx, RemoveClientInput(name="laptop", confirm="laptop"))
    assert store.host_by_address("10.8.0.4") is None
    assert removed.action == "remove"
    assert ("remove", "laptop") in fake.calls
    assert "laptop" not in app_mod.container.clientmeta.load()

    log_text = Path(app_mod.container.config.action_log).read_text(encoding="utf-8")
    for action in ("add", "client_details", "clients_export", "disable", "enable", "remove"):
        needle = "action=%s " % action
        assert any(
            "user=token-win ip=10.8.0.5" in line and needle in line for line in log_text.splitlines()
        ), "missing action log entry for %s" % action
