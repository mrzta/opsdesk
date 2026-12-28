"""The old and the new root helper do the same (see root_tools.py). Linux and root only, as on GitHub."""

import importlib
import os
import pkgutil
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

if sys.platform != "linux" or os.geteuid() != 0 or not shutil.which("go"):
    pytest.skip("needs Linux, root and Go", allow_module_level=True)

import root_cases
from root_tools import HERE, ROOT, Both, Side, template, tools

PARTS = [importlib.import_module("root_cases." + m.name) for m in pkgutil.iter_modules(root_cases.__path__)]


@pytest.fixture(scope="session")
def new(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("go") / "sandbox"
    subprocess.run(["go", "build", "-o", str(path), "./cmd/sandbox"], cwd=ROOT, check=True)
    return path


@pytest.fixture(scope="session")
def seeded(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return template(tmp_path_factory.mktemp("seed") / "server")


@pytest.mark.parametrize(
    ("part", "name"),
    [pytest.param(p, n, id=f"{p.__name__.rsplit('.')[-1]}: {n}") for p in PARTS for n in p.SCENARIOS],
)
def test_same(part, name: str, new: Path, seeded: Path, tmp_path: Path) -> None:
    sides = []
    cases = part.__name__.rsplit(".")[-1]
    for side in ("old", "new"):
        dir = tmp_path / side
        shutil.copytree(seeded, dir, symlinks=True)
        conf = dir / "etc" / "opsdesk-vpn" / "server.conf"
        conf.write_text(re.sub(r"(?m)^PROFILE_HOME=.*$", f"PROFILE_HOME={dir}/home/pi", conf.read_text()))
        tools(dir, getattr(part, "TOOLS", {}))
        command = (
            [sys.executable, str(HERE / "root_old.py"), str(dir)]
            if side == "old"
            else [str(new), str(dir), "helper"]
        )
        sides.append(Side(side, dir, command, cases))
    both = Both(sides[0], sides[1], name)
    try:
        part.SCENARIOS[name](both)
    finally:
        diffs = both.finish()
        if hasattr(part, "after"):
            part.after(both)
    assert not diffs, "\n" + "\n".join(diffs)
