#!/usr/bin/env python3
"""The version of the commit being built: one number for the server and the Windows app.

It comes from the commit alone, so builds that run side by side agree: pyproject.toml's X.Y.Z at the commit
that set it, and one more on the last place for every commit since. Raise X or Y there to choose a number
yourself: the server and the Windows app are then both published with it.

  next-version.py              the version (X.Y.Z)
  next-version.py --desktop    the tag to publish the Windows app as (desktop-vX.Y.Z), or nothing when
                               it is the same as in its newest release
Run from the repository root, with the whole history and the tags fetched.
"""

import re
import subprocess
import sys
import tomllib

SEMVER = re.compile(r"^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")


def parse(v):
    m = SEMVER.match("v" + v.lstrip("v"))
    if not m:
        raise SystemExit("not a version: %r" % v)
    return tuple(int(x) for x in m.groups())


def fmt(t):
    return "%d.%d.%d" % t


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout


def newest(kind=""):
    found = (t.removeprefix(kind) for t in git("tag", "-l", kind + "v*").split())
    return max((parse(t) for t in found if SEMVER.match(t)), default=(0, 0, 0))


def current():
    with open("pyproject.toml", "rb") as f:
        major, minor, patch = parse(tomllib.load(f)["project"]["version"])
    chosen = git("log", "-1", "--format=%H", "-G", "^version = ", "--", "pyproject.toml").strip()
    return major, minor, patch + int(git("rev-list", "--count", chosen + "..HEAD"))


def windows(kind, *folders):
    """The tag of the Windows app, or nothing when its code is as in its newest release."""
    now, old = current(), newest(kind)
    if old >= now:
        return ""  # already released, or an old commit built again
    if old[:2] == now[:2]:
        code = [*folders]
        for f in folders:
            code += [":(exclude,glob)%s/**/%s" % (f, x) for x in ("*.md", "*_test.go")]
        if not git("diff", "--name-only", kind + "v" + fmt(old), "HEAD", "--", *code).strip():
            return ""
    return kind + "v" + fmt(now)


def main(argv):
    if argv == ["--desktop"]:
        return windows("desktop-", "desktop", "frontend/desktop", "frontend/src")
    if argv:
        raise SystemExit(__doc__)
    if newest() > current():
        raise SystemExit("version %s is already released: build the newest commit" % fmt(newest()))
    return fmt(current())


if __name__ == "__main__":
    print(main(sys.argv[1:]))
