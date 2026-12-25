#!/usr/bin/env python3
"""Visual regression check for the running app: desktop/phone, light/dark screenshots.

Usage:
  python3 devtools/visual-check.py http://127.0.0.1:8099 /machines /machines/local \
      --out /tmp/visual --baseline tests/visual-baseline [--update]

It uses chrome-headless-shell from ~/.cache/ms-playwright (or CHROME), captures each page
at 1400 px and 390 px in light and dark scheme, writes a sha256 manifest, and compares it
with the baseline manifest when one exists. No third-party packages; never run in CI
(the release workflow only builds and releases).
"""

import argparse
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

WIDTHS = (1400, 390)
HEIGHTS = {1400: 1600, 390: 2400}
SCHEMES = ("light", "dark")
DARK_ARGS = ["--blink-settings=preferredColorScheme=0"]


def find_chrome():
    env = os.environ.get("CHROME")
    if env and os.path.exists(env):
        return env
    roots = [
        os.path.expanduser("~/.cache/ms-playwright/chromium_headless_shell-*"),
        os.path.expanduser("~/.cache/ms-playwright/chromium-*"),
    ]
    for pattern in roots:
        for root in sorted(glob.glob(pattern), reverse=True):
            for rel in (
                "chrome-headless-shell-linux64/chrome-headless-shell",
                "chrome-linux/headless_shell",
                "chrome-linux/chrome",
            ):
                cand = os.path.join(root, rel)
                if os.path.exists(cand) and os.access(cand, os.X_OK):
                    return cand
    for name in ("chrome-headless-shell", "chromium", "chromium-browser", "google-chrome"):
        found = shutil.which(name)
        if found:
            return found
    return ""


def safe_name(path):
    text = path.strip("/") or "home"
    return re.sub(r"[^a-zA-Z0-9._-]+", "-", text.replace("/", "-")).strip("-") or "home"


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def capture(chrome, base_url, path, out_dir, width, scheme, timeout=25):
    url = base_url.rstrip("/") + (path if path.startswith("/") else "/" + path)
    target = out_dir / ("%s-%d-%s.png" % (safe_name(path), width, scheme))
    argv = [
        chrome,
        "--no-sandbox",
        "--disable-gpu",
        "--hide-scrollbars",
        "--window-size=%d,%d" % (width, HEIGHTS.get(width, 1600)),
        "--screenshot=%s" % target,
    ]
    if scheme == "dark":
        argv += DARK_ARGS
    argv.append(url)
    subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout, check=True)
    if not target.exists() or target.stat().st_size == 0:
        raise RuntimeError("chrome did not write %s" % target)
    return target


def manifest_for(directory):
    out = {}
    for p in sorted(Path(directory).glob("*.png")):
        out[p.name] = digest(p)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("base_url", nargs="?", help="running app URL, e.g. http://127.0.0.1:8099")
    ap.add_argument("paths", nargs="*", default=["/", "/machines"], help="pages to capture")
    ap.add_argument("--out", default="", help="output directory")
    ap.add_argument("--baseline", default="", help="baseline directory with manifest.json")
    ap.add_argument("--update", action="store_true", help="replace the baseline with these captures")
    args = ap.parse_args(argv)
    if not args.base_url:
        ap.error("base_url is required")
    chrome = find_chrome()
    if not chrome:
        print("no headless Chrome found; set CHROME to chrome-headless-shell", file=sys.stderr)
        return 2
    out_dir = Path(args.out) if args.out else Path(tempfile.gettempdir()) / "opsdesk-visual"
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = args.paths or ["/", "/machines"]
    for path in paths:
        for width in WIDTHS:
            for scheme in SCHEMES:
                p = capture(chrome, args.base_url, path, out_dir, width, scheme)
                print("captured", p)
    manifest = manifest_for(out_dir)
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    if args.update and args.baseline:
        baseline = Path(args.baseline)
        baseline.mkdir(parents=True, exist_ok=True)
        for name in manifest:
            shutil.copy2(out_dir / name, baseline / name)
        (baseline / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
        print("updated baseline in", baseline)
        return 0
    if args.baseline:
        baseline = Path(args.baseline)
        wanted = baseline / "manifest.json"
        if wanted.exists():
            old = json.loads(wanted.read_text())
            changed = sorted(k for k in set(old) | set(manifest) if old.get(k) != manifest.get(k))
            if changed:
                print("visual differences:", ", ".join(changed), file=sys.stderr)
                return 1
            print("visual check passed (%d screenshots match baseline)" % len(manifest))
            return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
