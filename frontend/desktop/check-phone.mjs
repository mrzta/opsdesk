import path from "node:path";
import fs from "node:fs";
import crypto from "node:crypto";
import { phoneRoutes } from "./check-phone-routes.mjs";

function base32Bytes(secret) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const char of String(secret).trim().replace(/[^A-Z2-7]/gi, "").toUpperCase()) {
    const value = alphabet.indexOf(char);
    if (value < 0) continue;
    bits += value.toString(2).padStart(5, "0");
  }
  const bytes = [];
  for (let at = 0; at + 8 <= bits.length; at += 8) bytes.push(parseInt(bits.slice(at, at + 8), 2));
  return Buffer.from(bytes);
}

export function totp(secret, now = Date.now()) {
  const key = base32Bytes(secret);
  if (!key.length) throw new Error("OPSDESK_TOTP_SECRET is not valid Base32");
  const step = Buffer.alloc(8);
  step.writeBigUInt64BE(BigInt(Math.floor(now / 1000 / 30)));
  const mac = crypto.createHmac("sha1", key).update(step).digest();
  const offset = mac[mac.length - 1] & 15;
  const value = ((mac[offset] & 127) << 24 |
    (mac[offset + 1] & 255) << 16 |
    (mac[offset + 2] & 255) << 8 |
    (mac[offset + 3] & 255)) >>> 0;
  return String(value % 1000000).padStart(6, "0");
}

async function signIn(page, desktopUrl) {
  const user = process.env.OPSDESK_USER || process.env.OPSDESK_USERNAME;
  const password = process.env.OPSDESK_PASSWORD;
  if (!user || !password) return;

  await page.goto(desktopUrl, { waitUntil: "domcontentloaded", timeout: 10000 });
  const username = page.locator('input[name="username"]');
  await username.or(page.locator(".dk-phone-nav")).first().waitFor({ timeout: 15000 });
  if (await username.count()) {
    await username.fill(user);
    const passwordInput = page.locator('input[name="password"]');
    await passwordInput.fill(password);
    await page.getByRole("button", { name: "Sign in" }).click();
  }

  const code = page.locator('input[name="code"]');
  await code.or(page.locator(".dk-phone-nav")).first().waitFor({ timeout: 15000 });
  if (await code.count()) {
    const secret = process.env.OPSDESK_TOTP_SECRET || process.env.OPSDESK_TOTP;
    if (!secret) throw new Error("Sign-in asked for a code but OPSDESK_TOTP_SECRET is not set");
    await code.fill(totp(secret));
    await page.getByRole("button", { name: "Verify" }).click();
  }
  await page.locator(".dk-phone-nav").waitFor({ timeout: 15000 });
}

export async function phoneCheck(page, desktopUrl, pictureDir) {
  const result = {
    pageErrors: {},
    consoleErrors: {},
    sideways: {},
    smallTouchTargets: {},
    smallInputs: {},
    ellipsis: {},
    overlaps: {},
    bottomBar: {},
    more: {},
  };
  await signIn(page, desktopUrl);
  await page.goto(desktopUrl, { waitUntil: "domcontentloaded", timeout: 10000 });

  let devices = [];
  try {
    devices = await page.evaluate(async () => {
      const response = await fetch("/api/v1/ops/devices.list", {
        headers: { Accept: "application/json" },
        credentials: "same-origin",
      });
      const body = await response.json();
      return body.ok ? body.result.devices : [];
    });
  } catch (error) {
    result.pageErrors.devices = [`Could not read devices: ${String(error)}`];
  }

  const context = page.context();
  const scenes = phoneRoutes(devices);
  fsDirectory(pictureDir);

  // Signed in once; each width then gets its own page, side by side.
  await Promise.all([360, 411, 600].map(async (width) => {
    const page = await context.newPage();
    const pageErrors = [];
    const consoleErrors = [];
    page.on("pageerror", (error) => pageErrors.push(String(error)));
    page.on("console", (message) => {
      if (message.type() === "error") consoleErrors.push(message.text());
    });
    await page.setViewportSize({ width, height: 780 });
    await page.goto(desktopUrl, { waitUntil: "domcontentloaded", timeout: 10000 });
    await page.locator(".dk-phone-nav").waitFor({ timeout: 20000 });
    for (const [name, hash] of scenes) {
      const pageErrorStart = pageErrors.length;
      const consoleErrorStart = consoleErrors.length;
      // Home and a machine live after the #, every other page under /desktop/app (nav.ts).
      const wanted = /^#\/($|m\/)/.test(hash) ? `/desktop/${hash}` : `/desktop/app${hash.slice(1)}`;
      await page.evaluate((to) => {
        history.pushState(null, "", to);
        dispatchEvent(new PopStateEvent("popstate"));
      }, wanted);
      // The page's own data and its lazy styles; a list that stays "Loading" is measured as it is.
      await page.waitForTimeout(350);
      await page.waitForFunction(() => ![...document.querySelectorAll(".dk-main *")].some((el) =>
        !el.childElementCount && /^(Loading|Opening|Reading)\b/.test(el.textContent) && el.getBoundingClientRect().height), null, { timeout: 4000 }).catch(() => {});
      await page.waitForTimeout(100);
      const key = `${name}-${width}`;

      const found = await page.evaluate(() => {
        const isVisible = (el) => {
          const r = el.getBoundingClientRect();
          const style = getComputedStyle(el);
          return r.width > 0 && r.height > 0 &&
            style.visibility !== "hidden" && style.display !== "none";
        };
        const describe = (el) => {
          const r = el.getBoundingClientRect();
          const className = typeof el.className === "string" && el.className
            ? `.${el.className.trim().replace(/\s+/g, ".")}`
            : "";
          return `${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ""}${className}:${Math.round(r.left)}-${Math.round(r.right)}:${Math.round(r.top)}-${Math.round(r.bottom)}`;
        };
        const sideways = [...document.querySelectorAll("*")].filter((el) => {
          const r = el.getBoundingClientRect();
          return r.width > 0 && (r.left < -1 || r.right > innerWidth + 1);
        }).slice(0, 30).map(describe);

        const targets = [...document.querySelectorAll("button,a,input,select,[role='button']")]
          .filter(isVisible)
          .filter((el) => {
            if (el.matches("input[type='checkbox'],input[type='radio']")) return false;
            if (el.matches("a") && el.closest("p,li,td,dd,span,label")) {
              const style = getComputedStyle(el);
              if (style.display === "inline") return false;
            }
            const r = el.getBoundingClientRect();
            return r.width < 44 || r.height < 44;
          }).slice(0, 30).map(describe);

        const inputs = [...document.querySelectorAll("input,textarea,select")]
          .filter(isVisible)
          .filter((el) => {
            if (el.matches("input[type='checkbox'],input[type='radio'],input[type='range'],input[type='color']")) return false;
            return parseFloat(getComputedStyle(el).fontSize) < 16;
          }).slice(0, 30).map((el) => `${describe(el)}:${getComputedStyle(el).fontSize}`);

        const ellipsis = [...document.querySelectorAll("*")].filter(isVisible).filter((el) => {
          const style = getComputedStyle(el);
          if (style.textOverflow !== "ellipsis" || style.overflow !== "hidden") return false;
          return el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1;
        }).filter((el) => !el.title && !el.getAttribute("aria-label") && !el.getAttribute("aria-labelledby"))
          .slice(0, 30).map(describe);

        const nav = document.querySelector(".dk-phone-nav");
        const navRect = nav ? nav.getBoundingClientRect() : null;
        const navStyle = nav ? getComputedStyle(nav) : null;
        const bottomBar = {
          visible: !!navRect && navRect.width > 0 && navRect.height > 0 && navStyle?.display !== "none",
          atBottom: !!navRect && Math.abs(navRect.bottom - innerHeight) <= 2,
          insideWidth: !!navRect && navRect.left >= -1 && navRect.right <= innerWidth + 1,
          coveredElements: [],
        };
        if (navRect) {
          bottomBar.coveredElements = [...document.querySelectorAll(".dk-main button,.dk-main a,.dk-main input,.dk-main select,[role='dialog']")]
            .filter(isVisible)
            .filter((el) => {
              const r = el.getBoundingClientRect();
              return r.left < navRect.right && r.right > navRect.left &&
                r.top < navRect.bottom && r.bottom > navRect.top;
            }).slice(0, 20).map(describe);
        }

        const surfaces = [...document.querySelectorAll(".dk-phone-nav,.dk-phone-tools,[role='dialog'],dialog,.dlg,.tray")]
          .filter(isVisible)
          .map((el) => ({ el, r: el.getBoundingClientRect() }));
        const overlaps = [];
        for (let i = 0; i < surfaces.length; i++) {
          for (let j = i + 1; j < surfaces.length; j++) {
            const a = surfaces[i];
            const b = surfaces[j];
            if (a.el.contains(b.el) || b.el.contains(a.el)) continue;
            const left = Math.max(a.r.left, b.r.left);
            const top = Math.max(a.r.top, b.r.top);
            const right = Math.min(a.r.right, b.r.right);
            const bottom = Math.min(a.r.bottom, b.r.bottom);
            if (right - left > 2 && bottom - top > 2) {
              overlaps.push(`${describe(a.el)} <> ${describe(b.el)}`);
            }
          }
        }
        return { sideways, targets, inputs, ellipsis, overlaps, bottomBar };
      });

      if (found.sideways.length) result.sideways[key] = found.sideways;
      if (found.targets.length) result.smallTouchTargets[key] = found.targets;
      if (found.inputs.length) result.smallInputs[key] = found.inputs;
      if (found.ellipsis.length) result.ellipsis[key] = found.ellipsis;
      if (found.overlaps.length) result.overlaps[key] = found.overlaps;
      if (!found.bottomBar.visible || !found.bottomBar.atBottom ||
          !found.bottomBar.insideWidth || found.bottomBar.coveredElements.length) {
        result.bottomBar[key] = found.bottomBar;
      }

      const pageErrorsNow = pageErrors.slice(pageErrorStart);
      const consoleErrorsNow = consoleErrors.slice(consoleErrorStart);
      if (pageErrorsNow.length) result.pageErrors[key] = pageErrorsNow;
      if (consoleErrorsNow.length) result.consoleErrors[key] = consoleErrorsNow;

      await page.screenshot({ path: path.join(pictureDir, `phone-${name}-${width}x780.png`) });

      if (name === "home") {
        const more = page.locator(".dk-phone-nav button[aria-haspopup=dialog]").last();
        if (await more.count()) {
          await more.click();
          await page.waitForTimeout(100);
          if (!await page.getByRole("dialog", { name: "More" }).isVisible()) {
            result.more[key] = "More did not open";
          }
          await page.keyboard.press("Escape");
        }
      }
    }
    await page.close();
  }));
  return result;
}

function fsDirectory(directory) {
  fs.mkdirSync(directory, { recursive: true });
}
