// Shows the built console with sample data, takes pictures of every page and the main windows, and checks them: nothing may scroll
// sideways, go wrong in the browser's console, or break the server's Content-Security-Policy. For developers, and not part of the build.
//
//   npm run build
//   PLAYWRIGHT=/folder/with/node_modules/ node test/preview.mjs ../static /tmp/pictures [only]
//
// PLAYWRIGHT is where `playwright` is installed (the slash at the end counts); without it the folder of this file is tried.
// `only` is what has to be in the name of a picture, like "devices,phone" or "keyboard".
import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import path from "node:path";

const { chromium } = createRequire(process.env.PLAYWRIGHT || import.meta.url)("playwright");
const [dir, out, only = ""] = process.argv.slice(2);
if (!dir || !out) throw new Error("Give the folder of the built files and the folder for the pictures.");
fs.mkdirSync(out, { recursive: true });

// ---- sample data, in the shapes of internal/core

const now = Math.floor(Date.now() / 1000);
const DAY = 86_400;
const open = { mode: "", devices: [], people: [], lan: false };
const device = (name, display, n, person, type, more = {}) => ({
  name, display, ip: `10.8.0.${n}`, host: `${name}.int.example.com`, enabled: true, online: true, state: "online", state_text: "Online · 2 h 10 min", online_since: now - 7800,
  last_seen: now - 20, type, tunnel: "full", rate_up: 1200, rate_down: 48_000, today_h: "210 MB", month_h: "4.2 GB", from_display: "203.0.113.24",
  expiry: { state: "none", label: "" }, person, by_app: true, reach: { ...open, from: "" }, ...more,
});
const gone = (ago, words) => ({ online: false, state: "offline", state_text: `Seen ${words} ago`, last_seen: now - ago, rate_up: 0, rate_down: 0 });
const off = { enabled: false, online: false, state: "disabled", state_text: "Disabled", rate_up: 0, rate_down: 0 };
const some = [
  device("lenovo", "lenovo", 2, "zoe", "laptop", { this_device: true, share: { net: "192.168.0.0/24", state: "on", all: false } }),
  device("asus-ubuntu", "asus-ubuntu", 3, "zoe", "laptop", { share: { net: "192.168.0.0/24", state: "asked", all: false, exit: "asked" } }),
  device("mac", "mac", 4, "zoe", "server", { rate_down: 0, rate_up: 0, share: { net: "", state: "", all: false, exit: "on" } }),
  device("pixel", "Pixel 9", 5, "zoe", "phone", gone(3 * 3600, "3 h")),
  device("tablet", "Tablet", 6, "sam", "tablet", off),
  device("office-router", "Office router", 7, "", "router", { by_app: false, reach: { ...open, mode: "none", from: "device" }, expiry: { state: "active", label: "Temporary · 11 days left", when: now + 11 * DAY, left_secs: 11 * DAY } }),
];
const crowd = ["zoe", "sam", "kim", "maximiliane-von-hohenfels", "anna", "jonas", "office-team", "grandma"];
const kinds = [["Galaxy Tab S9 in the living room", "tablet"], ["Work laptop (Lenovo ThinkPad X1)", "laptop"], ["Pixel 9 Pro", "phone"], ["Raspberry Pi behind the television", "server"]];
const many = Array.from({ length: 25 }, (_, i) => {
  const [what, type] = kinds[i % 4];
  const person = crowd[i % 8];
  return device(`device-${i + 1}`, i % 5 ? `${person}'s ${what}`.slice(0, 40) : what, i + 2, person, type, i % 3 === 2 ? gone((i + 1) * 9000, "a while") : i % 11 === 7 ? off : i === 3 ? { share: { net: "192.168.178.0/24", state: "on", all: true, exit: "on" } } : {});
});
const person = (name, email, devices, more = {}) => ({
  name, email, on: true, created: now - 100 * DAY, seen: now - 7200, reach: open, invite: null,
  devices: devices.filter((d) => d.person === name).map((d) => ({ name: d.name, display: d.display, state: d.state, state_text: d.state_text })), ...more,
});
const nodes = [
  { name: "PIA-UK-London", exit: true, lost: 0, provider: "pia", place: "UK London", problem: "", devices: ["pixel"] },
  { name: "lenovo", exit: false, alive: true, lost: 0, problem: "", devices: [] }, // shares its network
  { name: "mac", exit: true, alive: true, lost: 0, problem: "", devices: [] },
  { name: "proton-nl", exit: true, lost: 1260, provider: "file", place: "", problem: "", devices: ["office-router"] },
];
const links = (devices, list, exits = {}) => ({ nodes: list, exits, dns: {}, fallback: [], home: [], devices: devices.filter((d) => !list.some((n) => n.exit && n.name === d.name)).map((d) => ({ name: d.name, full: d.name !== "tablet" })) });
const LIST = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/pro.txt";
const network = (blocking) => ({
  network: {
    vpn: { state: { key: "up", label: "Running", tone: "ok", since: now - 20 * DAY, detail: "" }, port: 51820, up_since: now - 20 * DAY },
    dns: {
      state: { key: "answering", label: "Answering", tone: "ok", since: 0, detail: "" }, service: { installed: true },
      blocking: {
        enabled: blocking, nightly: blocking, lists: [LIST], counts: { [LIST]: 184_211 }, allow: ["example.org"], domains_blocked: 184_211, lists_updated: now - 30_000, lists_error: "", queries_today: 14_208, blocked_pct_today: 12.4,
        presets: [{ label: "HaGeZi Pro (ads and trackers)", url: LIST }, { label: "OISD Big (ads)", url: "https://big.oisd.nl/domainswild" }, { label: "StevenBlack (hosts)", url: "https://example.net/hosts" }],
      },
    },
    lan: { available: true, lan_access: false, subnet: "192.168.1.0/24", client_to_client: false, c2c_source: "opsdesk", split_clients: [{ name: "tablet", has_lan: false }] },
  },
});
const qr = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 29 29"><rect width="29" height="29" fill="#fff"/><path d="${Array.from({ length: 400 }, (_, i) => ((i * 7919) % 13 < 6 ? `M${4 + (i % 21)} ${4 + Math.floor(i / 21)}h1v1h-1z` : "")).join("")}"/></svg>`;
const common = {
  "server.settings": { configured: true, published_port: "", settings: { host: "vpn.example.com", port: "51820", mtu: "1420", keepalive: "25", client_allowed_ips: "0.0.0.0/0", subnet: "10.8.0.0/24", lan_interface: "eth0" }, interfaces: [{ name: "eth0", network: "192.168.1.0/24" }] },
  "names.list": { names: [{ name: "printer", address: "192.168.0.20" }, { name: "disk", address: "192.168.0.31" }], ending: "int.example.com", alone: false, clashes: [] },
  "network.summary": network(true),
  "mail.view": { host: "smtp.example.com", port: 587, user: "zoe@example.com", has_password: true, from: "zoe@example.com", to: "zoe@example.com", on: ["exit", "signin", "update"], waiting: 0, problem: "" },
  "security.view": {
    totp_enabled: true, recovery_left: 7, passkeys_why: "", passkeys_at: "", passkeys: [{ id: "p1", name: "Windows PC", created: now - 40 * DAY }],
    sessions: [{ browser: "Firefox on Windows", ip: "10.8.0.2", seen: now, current: true, created: now - 9000 }, { browser: "Chrome on Android", ip: "203.0.113.24", seen: now - 2 * DAY, current: false, created: now - 5 * DAY }],
  },
  "app_tokens.list": { tokens: [{ id: "t1", name: "OpsDesk on lenovo", expires: now + 300 * DAY, last_used: now - 3600, device: "lenovo", scope: "manage" }] },
  "web_interface.get": { part: { on: true, password_sign_in: true, needs_code: true, command: "docker exec opsdesk-vpn opsdesk web on", inside_only: false, vpn_address: "https://10.8.0.1:8090", domain: { name: "", url: "", until: 0, problem: "", busy: false, next: 0 } } },
  "clients.sheet_live": { lan_access: false, lan_global: true },
  "links.provider_places": { places: [{ id: "uk", name: "UK London" }, { id: "nl", name: "Netherlands" }], account: false },
  "people.add": { name: "anna", password: "FAKE-FAKE-FAKE-FAKE" },
  "people.password": { name: "sam", password: "FAKE-FAKE-FAKE-FAKE" },
  "people.invite": { token: "sample" },
  "invites.create": { token: "sample" },
  "invites.link": { link: "https://vpn.example.com/i/a-link-that-is-only-a-sample-and-opens-nothing", svg: qr },
  "mail.invite": { to: "anna@example.com" },
  "updates.check": { check: { newer: false } },
  "security.start_2fa": { key: "SAMPLE KEY ONLY", qr: `data:image/svg+xml,${encodeURIComponent(qr)}` },
  "security.confirm_2fa": { codes: Array.from({ length: 8 }, (_, i) => `sample-${i + 1}`) },
};
const WORLDS = {
  some: {
    "clients.list": { clients: some }, "links.list": links(some, nodes, { pixel: "PIA-UK-London", "office-router": "proton-nl" }),
    "people.list": { people: [
      person("zoe", "zoe@example.com", some), person("sam", "", some, { reach: { ...open, mode: "own" }, invite: { state: "used", expires: now + 9 * DAY, used: now - 7e4, used_from: "203.0.113.9" } }),
      person("kim", "kim@example.com", some, { seen: 0, invite: { state: "active", expires: now + 4 * DAY, used: 0, used_from: "" } }),
      person("lee", "lee@example.com", some, { seen: 0, invite: { state: "expired", expires: now - DAY, used: 0, used_from: "" } }),
    ] },
  },
  calm: {
    "clients.list": { clients: some.map(({ share: _, ...d }) => d) }, "links.list": links(some, nodes.slice(0, 2), { pixel: "PIA-UK-London" }),
    "people.list": { people: [person("zoe", "zoe@example.com", some), person("sam", "", some)] },
  },
  many: {
    "clients.list": { clients: many }, "links.list": links(many, nodes.slice(0, 1), Object.fromEntries(many.filter((_, i) => i % 4 === 1).map((d) => [d.name, "PIA-UK-London"]))),
    "people.list": { people: crowd.map((p, i) => person(p, `${p}@example.com`, many, i === 7 ? { on: false } : {})).concat(person("lee", "lee@example.com", many)) },
  },
  empty: {
    "clients.list": { clients: [] }, "links.list": links([], []), "people.list": { people: [] }, "network.summary": network(false),
    "names.list": { names: [], ending: "", alone: false, clashes: [] }, "mail.view": { host: "", port: 0, user: "", has_password: false, from: "", to: "", on: [], waiting: 0, problem: "" }, "app_tokens.list": { tokens: [] },
  },
  down: null, // every answer is a failure of the server
  slow: {}, // no answer comes
  first: { session: { two_factor: false } },
  setup: { session: { vpn_ready: false }, "server.settings": { ...common["server.settings"], configured: false } },
};

WORLDS.plain = { ...WORLDS.calm, session: { address: "" } }; // without a name that browsers trust

// ---- a server that only knows the sample data. The first part of the address is the world: /some/...

const CSP = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'";
const KINDS = { ".js": "text/javascript", ".css": "text/css", ".html": "text/html", ".svg": "image/svg+xml", ".png": "image/png" };
const missing = new Set();
const server = http.createServer((q, r) => {
  const { pathname } = new URL(q.url, "http://x");
  const world = /world=(\w+)/.exec(q.headers.cookie ?? "")?.[1] ?? "some";
  const json = (body, status = 200) => { r.writeHead(status, { "content-type": "application/json" }); r.end(JSON.stringify(body)); };
  const own = WORLDS[world];
  if (pathname === "/api/v1/session") return own || world === "down" ? json({ ok: true, result: { user: "admin", csrf: "x", app_version: "4.26.0", api_version: 1, vpn_ready: true, two_factor: true, address: "https://vpn.example.com", ...own?.session } }) : json({ ok: false }, 500);
  if (pathname.startsWith("/api/v1/files/clients/")) { r.writeHead(200, { "content-type": "image/svg+xml" }); return r.end(qr); }
  if (pathname.startsWith("/api/v1/ops/")) {
    const op = pathname.slice(12);
    if (!own) return json({ ok: false, error: { code: "helper_failed", message: "Could not reach the VPN: the service that runs it is not there." } }, 502);
    if (world === "slow") return;
    const result = own[op] ?? common[op];
    if (result) return json({ ok: true, result });
    if (q.method === "POST") return json({ ok: true, result: { warnings: [] } });
    missing.add(op);
    return json({ ok: false, error: { code: "sample", message: `No sample data for ${op}.` } }, 404);
  }
  const file = pathname === "/" ? path.join(dir, "app/index.html") : path.join(dir, path.normalize(pathname).replace(/^\/static/, ""));
  fs.readFile(file, (e, body) => {
    r.writeHead(e ? 404 : 200, { "content-type": KINDS[path.extname(file)] ?? "text/plain", "content-security-policy": CSP });
    r.end(body);
  });
});

// ---- what to show

const press = (name, role = "button") => (p) => p.getByRole(role, { name, exact: true }).first().click();
const menu = (row, item) => async (p) => { await press(`Actions for ${row}`)(p); await press(item, "menuitem")(p); };
const then = (...steps) => async (p) => { for (const s of steps) { await s(p); await p.waitForTimeout(150); } };
const type = (label, text) => (p) => p.getByLabel(label, { exact: true }).fill(text);
const SCENES = [
  ["overview", "some", "overview"], ["overview-calm", "calm", "overview"], ["overview-empty", "empty", "overview"], ["overview-down", "down", "overview"], ["overview-loading", "slow", "overview"],
  ["devices", "some", "devices"], ["devices-many", "many", "devices"], ["devices-empty", "empty", "devices"], ["devices-down", "down", "devices"], ["devices-loading", "slow", "devices"],
  ["devices-person", "many", "devices?person=zoe"], ["devices-nothing", "some", "devices", (p) => p.getByRole("searchbox").fill("nothing is called this")],
  ["people", "some", "people"], ["people-many", "many", "people"], ["people-empty", "empty", "people"],
  ["exits", "some", "exits"], ["exits-empty", "empty", "exits"],
  ...["server", "access", "names", "ads", "mail", "signin", "web", "backup", "about"].map((s) => [`settings-${s}`, "some", `settings/${s}`]),
  ["settings-names-empty", "empty", "settings/names"], ["settings-mail-empty", "empty", "settings/mail"],
  ["open-device", "some", "devices/lenovo"], ["open-device-asks", "some", "devices/asus-ubuntu"], ["open-device-exit", "some", "devices/office-router"], ["open-person", "some", "people/sam"],
  ["open-menu", "some", "devices", press("Actions for lenovo")],
  ["window-add-device", "some", "devices", press("Add device")], ["window-wireguard", "some", "devices", then(press("Add device"), (p) => p.getByText("iPhone, iPad").click())],
  ["window-invite", "some", "people", press("Invite person")],
  ["window-invited", "some", "people", then(press("Invite person"), (p) => p.getByPlaceholder("anna", { exact: true }).fill("anna"), (p) => p.getByPlaceholder("anna@example.com").fill("anna@example.com"), press("Invite"), (p) => p.waitForTimeout(500))],
  ["window-another", "some", "people", menu("zoe", "Add a device")], ["window-access", "some", "people", menu("sam", "What they may reach")],
  ["window-share", "some", "overview", press("Answer about the network of asus-ubuntu")], ["window-exit-node", "some", "overview", press("Answer about asus-ubuntu as an exit node")],
  ["window-setup", "some", "devices", menu("lenovo", "Set up again")], ["window-code", "some", "devices", then(menu("lenovo", "Set up again"), (p) => p.getByText("Code or file").click(), (p) => p.waitForTimeout(300))],
  ["window-remove", "some", "devices", menu("lenovo", "Remove")], ["window-turn-off", "some", "devices", menu("Pixel 9", "Turn off")], ["window-turn-off-person", "some", "people", menu("zoe", "Turn off")],
  ["window-edit", "some", "devices", menu("Office router", "Name and end of access")],
  ["window-add-exit", "some", "exits", press("Add exit node")], ["window-use-exit", "some", "exits", menu("PIA-UK-London", "Choose devices for it")], ["window-remove-exit", "some", "exits", menu("PIA-UK-London", "Remove")],
  ["window-password", "some", "settings/signin", press("Change the password")], ["window-name", "plain", "settings/web", press("Show me how")], ["window-backup", "some", "settings/backup", press("Download")],
  ["start-two-factor", "first", ""], ["start-two-factor-code", "first", "", then(type("Your password, once more", "sample"), press("Next"))], ["start-setup", "setup", ""],
  ["start-setup-more", "setup", "", (p) => p.getByText("More options").click()],
];
const SIZES = { pc: { width: 1366, height: 860 }, wide: { width: 1920, height: 1080 }, phone: { width: 390, height: 844 } };

await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
const base = `http://127.0.0.1:${server.address().port}/`;
const browser = await chromium.launch();
let failed = 0;
const say = (name, problems) => { failed += problems.length; console.log(problems.length ? `BAD ${name}: ${problems.join(" | ")}` : `ok  ${name}`); };

async function page(world, hash, size, scheme) {
  const context = await browser.newContext({ viewport: size, colorScheme: scheme, reducedMotion: "reduce", hasTouch: size === SIZES.phone });
  await context.addCookies([{ name: "world", value: world, url: base }]);
  const p = await context.newPage();
  const bad = [];
  p.on("pageerror", (e) => bad.push(String(e)));
  // A failure of the server is logged by the browser too. That is what the world "down" is for.
  p.on("console", (m) => m.type() === "error" && !(world === "down" && /Failed to load resource/.test(m.text())) && bad.push(m.text()));
  await p.goto(`${base}#${hash}`);
  await p.waitForTimeout(world === "down" ? 2200 : 500); // a read is asked a second time after a moment
  return { p, bad, end: () => context.close() };
}

async function picture(name, [, world, hash, act], size, scheme) {
  const { p, bad, end } = await page(world, hash, SIZES[size], scheme);
  try {
    await act?.(p);
    await p.waitForTimeout(250);
    const seen = await p.evaluate(() => {
      const top = [...document.querySelectorAll("dialog[open]")].pop();
      const small = innerWidth < 500 ? [...(top ?? document).querySelectorAll("button, select, nav a, input:not([type=radio], [type=checkbox])")].filter((e) => e.checkVisibility() && !e.matches(".copy, .link, .switch, .file-btn input") && e.getBoundingClientRect().height < 43.5).map((e) => (e.ariaLabel || e.textContent || e.tagName).trim()) : [];
      return { sideways: document.documentElement.scrollWidth > innerWidth || (!!top && top.scrollWidth > top.clientWidth), small, open: !!top };
    });
    if (seen.sideways) bad.push("scrolls sideways");
    if (seen.small.length) bad.push(`too small for a thumb: ${seen.small.join(", ")}`);
    await p.screenshot({ path: path.join(out, `${name}.png`), fullPage: !seen.open });
  } catch (e) {
    bad.push(String(e).split("\n")[0]);
  }
  say(name, bad);
  await end();
}

/** With the keyboard only: open a device, close it, open a window from the menu, close it. The focus has to come back each time. */
async function keyboard(name, size) {
  const { p, bad, end } = await page("some", "devices", SIZES[size], "light");
  const at = () => p.evaluate(() => document.activeElement?.getAttribute("aria-label") || document.activeElement?.textContent?.trim() || document.activeElement?.tagName);
  const expect = async (what, want) => { const got = await want(); if (!got) bad.push(`${what} (the focus is on "${await at()}")`); };
  const shown = () => p.locator("dialog[open]").count();
  const tabTo = async (text) => { for (let i = 0; i < 60 && (await at()) !== text; i++) await p.keyboard.press("Tab"); return (await at()) === text; };
  await expect("the device can not be reached with Tab", () => tabTo("lenovo"));
  await p.keyboard.press("Enter");
  await p.waitForTimeout(300);
  await expect("Enter does not open the device", async () => (await shown()) === 1 && p.url().endsWith("#devices/lenovo"));
  await expect("the focus is not in the details", () => p.evaluate(() => !!document.activeElement?.closest("dialog")));
  await tabTo("Remove this device");
  await p.keyboard.press("Enter");
  await p.waitForTimeout(300);
  await expect("a window does not open over the details", async () => (await shown()) === 2);
  await p.keyboard.press("Escape");
  await p.waitForTimeout(300);
  await expect("Escape does not go back to the details", async () => (await shown()) === 1 && (await at()) === "Remove this device");
  await p.keyboard.press("Escape");
  await p.waitForTimeout(300);
  await expect("Escape does not close the details", async () => (await shown()) === 0 && p.url().endsWith("#devices"));
  await expect("the focus is not back on the device", async () => (await at()) === "lenovo");
  await p.keyboard.press("Tab");
  await tabTo("Actions for lenovo");
  await p.keyboard.press("Enter");
  await p.keyboard.press("ArrowDown");
  await p.keyboard.press("Enter");
  await p.waitForTimeout(300);
  await expect("the menu does not open a window", async () => (await shown()) === 1);
  await p.keyboard.press("Escape");
  await p.waitForTimeout(300);
  await expect("the focus is not back on the menu", async () => (await shown()) === 0 && (await at()) === "Actions for lenovo");
  await p.goBack();
  await p.waitForTimeout(200);
  say(name, bad);
  await end();
}

const want = (name) => only.split(",").every((part) => name.includes(part));
const jobs = [];
for (const size of Object.keys(SIZES)) {
  for (const scheme of ["light", "dark"]) for (const s of SCENES) { const name = `${s[0]}-${size}-${scheme}`; if (want(name)) jobs.push(() => picture(name, s, size, scheme)); }
  if (want(`keyboard-${size}`)) jobs.push(() => keyboard(`keyboard-${size}`, size));
}
await Promise.all(Array.from({ length: 6 }, async () => { for (let job; (job = jobs.shift());) await job(); }));
await browser.close();
server.close();
server.closeAllConnections();
if (missing.size) console.log(`No sample data for: ${[...missing].join(" ")}`);
if (failed) process.exitCode = 1;
