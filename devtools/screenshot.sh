#!/bin/sh
# Screenshot pages of a running demo server with the headless browser in ~/.cache/ms-playwright.
#   devtools/screenshot.sh BASE_URL OUT_DIR PATH[@WIDTH]...
#   devtools/screenshot.sh http://127.0.0.1:8099 /tmp/shots /app@1280 /app/devices@400
# The live stream keeps /app "loading" for ever, so chrome's own --screenshot hangs there:
# this opens each page, waits 3.5 s, then takes a full-page shot. One browser, closed at the end.
# Install the browser once with: npx -y playwright install chromium-headless-shell
set -eu
[ $# -ge 3 ] || { echo "usage: $0 BASE_URL OUT_DIR PATH[@WIDTH]..." >&2; exit 2; }
BASE=$1; OUT=$2; shift 2
EXE=$(find "$HOME/.cache/ms-playwright" -path "*chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell" -type f 2>/dev/null | sort | tail -n 1)
[ -x "$EXE" ] || { echo "no headless browser: npx -y playwright install chromium-headless-shell" >&2; exit 1; }
LIB="$HOME/.cache/opsdesk-screenshot"
if [ ! -d "$LIB/node_modules/playwright" ]; then
  mkdir -p "$LIB"
  (cd "$LIB" && npm init -y >/dev/null && npm i --no-audit --no-fund --loglevel=error playwright@1.66.1 >/dev/null)
fi
mkdir -p "$OUT"
NODE_PATH="$LIB/node_modules" node - "$BASE" "$OUT" "$EXE" "$@" <<'JS'
const { chromium } = require("playwright");
const [, , base, out, exe, ...pages] = process.argv;
(async () => {
  const browser = await chromium.launch({ executablePath: exe, args: ["--no-sandbox"] });
  try {
    for (const spec of pages) {
      const [path, w] = spec.split("@");
      const page = await browser.newPage({ viewport: { width: Number(w || 1280), height: 900 } });
      await page.goto(base + path, { waitUntil: "domcontentloaded", timeout: 20000 });
      await page.waitForTimeout(3500);
      const f = `${out}/${path.replace(/\W+/g, "_") || "root"}-${w || 1280}.png`;
      await page.screenshot({ path: f, fullPage: true });
      console.log(f);
      await page.close();
    }
  } finally {
    await browser.close();
  }
})();
JS
