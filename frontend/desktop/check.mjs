import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { phoneCheck as runPhoneCheck } from "./check-phone.mjs";

const args = process.argv.slice(2);
const phone = args.includes("--phone");
const positional = args.filter((arg) => arg !== "--phone");
const [positionalUrl, positionalPictures] = positional;
const baseUrl = positionalUrl || process.env.OPSDESK_SERVER || process.env.OPSDESK_SERVER_URL || process.env.OPSDESK_URL;
const pictureDir = positionalPictures || process.env.OPSDESK_PICTURES || "phone-check";
if (!baseUrl) {
  console.error("Usage: node check.mjs [--phone] [base URL] [folder for pictures] (or set OPSDESK_SERVER)");
  process.exit(2);
}

const require = createRequire(import.meta.url);
let playwright;
try {
  playwright = require(process.env.OPSDESK_PLAYWRIGHT || process.env.HOME + "/.cache/opsdesk-screenshot/node_modules/playwright-core");
} catch (error) {
  console.error("Could not load playwright-core. Set OPSDESK_PLAYWRIGHT.");
  process.exit(2);
}
const { chromium } = playwright;

const shells = process.platform === "win32"
  ? (process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, "ms-playwright") : "")
  : path.join(process.env.HOME || "", ".cache/ms-playwright");
const candidates = [];
if (process.env.OPSDESK_CHROME) candidates.push(process.env.OPSDESK_CHROME);
if (shells && fs.existsSync(shells)) {
  candidates.push(...fs.readdirSync(shells)
    .filter((name) => /^chromium_headless_shell-\d+$|^chromium-\d+$/.test(name))
    .flatMap((name) => {
      if (process.platform === "win32") return [path.join(shells, name, "chrome-win", "chrome.exe")];
      return [
        path.join(shells, name, "chrome-headless-shell-linux64", "chrome-headless-shell"),
        path.join(shells, name, "chrome-linux", "chrome"),
      ];
    })
    .filter((name) => fs.existsSync(name)));
}
if (!candidates.length) {
  console.error("No Chrome found. Set OPSDESK_CHROME or install the browser under ~/.cache/ms-playwright.");
  process.exit(2);
}

fs.mkdirSync(pictureDir, { recursive: true });
const desktopUrl = new URL("/desktop/", baseUrl).toString();
const pageErrors = [];
const consoleErrors = [];
const refusals = [];
const failedRequests = [];
const wide = {};
let browser;

const stop = setTimeout(() => {
  console.error("Check timed out after 110 seconds.");
  if (browser) void browser.close();
  process.exitCode = 2;
}, 110000);

async function setSize(page, width, height) {
  await page.setViewportSize({ width, height });
}

async function collect(page) {
  page.on("pageerror", (error) => pageErrors.push(String(error)));
  page.on("console", (message) => {
    const text = message.text();
    if (message.type() === "error") consoleErrors.push(text);
    if (/Content Security Policy|CSP|refused/i.test(text)) refusals.push(text);
  });
  page.on("requestfailed", (request) => failedRequests.push(`${request.method()} ${request.url()} ${request.failure()?.errorText || ""}`));
  page.on("response", (response) => {
    if (response.status() >= 400) failedRequests.push(`${response.request().method()} ${response.url()} HTTP ${response.status()}`);
  });
}

async function wideElements(page) {
  return page.evaluate(() => [...document.querySelectorAll("*")]
    .filter((el) => {
      const r = el.getBoundingClientRect();
      return r.width > 0 && (r.left < -1 || r.right > innerWidth + 1);
    })
    .slice(0, 30)
    .map((el) => `${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ""}${el.className && typeof el.className === "string" ? `.${el.className.trim().replace(/\s+/g, ".")}` : ""}:${Math.round(el.getBoundingClientRect().left)}-${Math.round(el.getBoundingClientRect().right)}`));
}

try {
  browser = await chromium.launch({ executablePath: candidates[0], headless: true });
  if (phone) {
    const context = await browser.newContext({
      viewport: { width: 360, height: 780 },
      isMobile: true,
      hasTouch: true,
    });
    await context.addInitScript(() => {
      window.chrome = window.chrome || {};
      window.chrome.webview = {
        postMessage() {},
        addEventListener(_type, fn) {
          queueMicrotask(() => fn({ data: JSON.stringify({ host: { vpn: true, up: true, section: "", kind: "phone" } }) }));
        },
        removeEventListener() {},
      };
    });
    const page = await context.newPage();
    const phoneResult = await runPhoneCheck(page, desktopUrl, pictureDir);
    console.log(JSON.stringify(phoneResult, null, 2));
    const wrong =
      Object.keys(phoneResult.pageErrors).length ||
      Object.keys(phoneResult.consoleErrors).length ||
      Object.keys(phoneResult.sideways).length ||
      Object.keys(phoneResult.smallTouchTargets).length ||
      Object.keys(phoneResult.smallInputs).length ||
      Object.keys(phoneResult.ellipsis).length ||
      Object.keys(phoneResult.overlaps).length ||
      Object.keys(phoneResult.bottomBar).length ||
      Object.keys(phoneResult.more).length;
    const summary = [
      `${Object.keys(phoneResult.sideways).length} sideways checks`,
      `${Object.keys(phoneResult.smallTouchTargets).length} small-target checks`,
      `${Object.keys(phoneResult.smallInputs).length} small-input checks`,
      `${Object.keys(phoneResult.ellipsis).length} ellipsis checks`,
      `${Object.keys(phoneResult.overlaps).length} overlap checks`,
      `${Object.keys(phoneResult.bottomBar).length} bottom-bar checks`,
      `${Object.keys(phoneResult.pageErrors).length + Object.keys(phoneResult.consoleErrors).length} console/page-error checks`,
    ];
    console.log(`Phone summary: ${summary.join("; ")}`);
    await context.close();
    if (wrong) process.exitCode = 1;
  } else {
  const context = await browser.newContext();
  const page = await context.newPage();
  await collect(page);
  await page.goto(desktopUrl, { waitUntil: "domcontentloaded", timeout: 10000 });

  let devices = [];
  try {
    devices = await page.evaluate(async () => {
      const response = await fetch("/api/v1/ops/devices.list", { headers: { Accept: "application/json" }, credentials: "same-origin" });
      const body = await response.json();
      return body.ok ? body.result.devices : [];
    });
  } catch (error) {
    consoleErrors.push(`Could not read devices: ${String(error)}`);
  }

  const server = devices.find((d) => d.kind === "server") || null;
  const phone = devices.find((d) => d.type === "phone" || d.type === "mobile") || devices.find((d) => d.kind === "vpn") || null;
  const scenes = [
    ["home", "#/"],
    server ? ["server", `#/m/${encodeURIComponent(server.id)}`] : null,
    phone ? ["phone", `#/m/${encodeURIComponent(phone.id)}`] : null,
  ].filter(Boolean);

  for (const [width, height] of [[1200, 760], [900, 600]]) {
    for (const scene of scenes) {
      if (!scene) continue;
      await setSize(page, width, height);
      await page.goto(desktopUrl + scene[1], { waitUntil: "domcontentloaded", timeout: 10000 });
      await page.waitForTimeout(500);
      const found = await wideElements(page);
      if (found.length) wide[`${scene[0]}-${width}`] = found;
      await page.screenshot({ path: path.join(pictureDir, `${scene[0]}-${width}x${height}.png`) });
    }

    await setSize(page, width, height);
    await page.goto(desktopUrl + "#/", { waitUntil: "domcontentloaded", timeout: 10000 });
    await page.keyboard.press("Control+k");
    await page.waitForTimeout(150);
    await page.screenshot({ path: path.join(pictureDir, `palette-${width}x${height}.png`) });
  }

  console.log(JSON.stringify({
    pageErrors,
    consoleErrors,
    cspRefusals: [...new Set(refusals)],
    failedRequests: [...new Set(failedRequests)],
    elementsWiderThanWindow: wide,
  }, null, 2));
  }
} finally {
  clearTimeout(stop);
  if (browser) await browser.close();
}
