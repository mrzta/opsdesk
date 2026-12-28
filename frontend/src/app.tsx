// The interface's shell: the places, one Add button. docs/ARCHITECTURE.md, "Interface".
import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { forgetPlans, session, type Session } from "./api";
import { onLinkClick, usePath, decode } from "./router";
import { usePveHosts } from "./views/proxmox/data";
import { useBackupBad } from "./views/backups/data";
import { Modals } from "./modal";
import { ProgressTray } from "./progress";
import { startTransfers } from "./transfers";
import { St } from "./views/dash/bits";
import { useSettings } from "./settings-store";
import type { Device, Tone } from "./types";
import { InstallBar, InstallLink } from "./install";
import { keepPush, PushBar } from "./push";
import { TerminalMenu, TerminalPage } from "./views/terminal";
import { useAttention, useDevices, useNetwork, useServices } from "./store";
import { useMode } from "./mode";
import { APP_NAME, SHORT_NAME } from "./brand";
import { PARTS } from "./views/network/common";
import { PLACE_ICONS } from "./icons";
import { PlusButton } from "./plus";
import { Palette, usePaletteKey } from "./palette";
import { serverHref, waitingCount } from "./views/updates/common";
import { ChevronDown, Menu, Search } from "lucide-preact";
import { useDismiss } from "./dismiss";

import { fetchPagesSoon, page } from "./lazy";
import { Boundary } from "./boundary";
import { failText } from "./crash";
import { StaleNote } from "./stale";
import { isWide, View } from "./pages";
import { filesHome } from "./views/files/part";
import { loadServerScheme } from "./scheme";

const SetupView = page(() => import("./views/setup").then((m) => m.SetupView));

type Place = { path: string; label: string };

const PLACES: Place[] = [
  { path: "/", label: "Home" },
  { path: "/network", label: "VPN" },
  { path: "/devices", label: "Devices" },
  { path: "/devices/proxmox", label: "Proxmox" }, // only with a Proxmox server (App)
  { path: "/apps", label: "Docker" },
  { path: "/updates", label: "Updates" },
  { path: "/updates/security", label: "Security" },
  { path: "/files", label: "Files" },
  { path: "/backups", label: "Backups" },
  { path: "/passwords", label: "Passwords" },
  { path: "/activity", label: "Activity" },
  { path: "/settings", label: "Settings" },
];

const BAR = ["/", "/network", "/devices", "/apps"];

function placeFor(path: string): Place {
  const at = (to: string) => PLACES.find((p) => p.path === to)!;
  if (path.startsWith("/alerts/")) return at("/settings");
  if (path === "/ask" || path.startsWith("/ask/")) return at("/activity");
  // Security's addresses lie under Updates and Settings.
  if (/^\/(updates\/security|settings\/security\/opsdesk)(\/|$)/.test(path)) return at("/updates/security");
  if (path === "/stacks" || path.startsWith("/stacks/")) return at("/apps");
  if (path === "/devices/proxmox" || path.startsWith("/devices/proxmox/")) return at("/devices/proxmox");
  return PLACES.slice(1).find((p) => path === p.path || path.startsWith(p.path + "/")) ?? PLACES[0];
}

type Item = { href: string; label: string; sub?: string; tone?: Tone } | { head: string } | "-";
type Tab = { path: string; label: string; count: number; bad: boolean; menu: Item[] };

/** The nav with a count badge and a click-open menu per place. Counts and rows come from the stores. */
function useTabs(): Tab[] {
  const { devices } = useDevices();
  const { network } = useNetwork();
  const { services } = useServices();
  const { items } = useAttention();
  const { settings } = useSettings();
  const { hosts: pveHosts } = usePveHosts();
  const backupsRed = useBackupBad();
  return useMemo(() => {
    const dev = (d: Device): Item => ({ href: `/app/devices/${encodeURIComponent(d.id)}`, label: d.name, sub: d.state.label, tone: d.state.tone });
    const servers = devices.filter((d) => d.managed);
    const waiting = waitingCount(devices);
    const behind = servers.filter((d) => d.updates?.pending || d.updates?.reboot);
    const peers = devices.filter((d) => !d.managed);
    const devTones = devices.map((d) => d.state.tone);
    const active = items.filter((i) => !i.dismissed);
    const dockerRed = services.some((s) => s.state.tone === "bad") || active.some((i) => i.severity === "critical" && i.target.url.startsWith("/app/apps"));
    const securityRed = active.some((i) => i.severity === "critical" && i.target.url.includes("/security"));
    const netState: Record<string, { label: string; tone: Tone } | undefined> = { vpn: network?.vpn.state, dns: network?.dns.state, "vpn/lan": network?.lan.state };
    const netParts: Item[] = PARTS.map(([key, label]) => ({ href: `/app/network${key && `/${key}`}`, label, sub: netState[key]?.label, tone: netState[key]?.tone }));
    const parts = settings?.parts ?? [];
    const count = (tones: Tone[]) => tones.filter((t) => t === "bad" || t === "warn").length;
    return [
      { path: "/", label: "Home", count: 0, bad: false, menu: [] },
      {
        path: "/network",
        label: "VPN",
        count: 0,
        bad: false,
        menu: netParts,
      },
      {
        path: "/devices",
        label: "Devices",
        count: count(devTones),
        bad: false,
        menu: [
          ...(servers.length ? [{ head: "Servers" } as Item, ...servers.map(dev)] : []),
          ...(peers.length ? [{ head: "Phones, laptops and others" } as Item, ...peers.slice(0, 6).map(dev)] : []),
          "-",
          { href: "/app/devices", label: "List" },
          { href: "/app/devices/map", label: "Map", sub: "What is where" },
          { href: "/app/add", label: "Add a device" },
        ],
      },
      ...(pveHosts?.length ? [{ path: "/devices/proxmox", label: "Proxmox", count: 0, bad: false, menu: [] }] : []),
      {
        path: "/apps",
        label: "Docker",
        count: 0,
        bad: dockerRed,
        menu: [
          { href: "/app/apps", label: "Stacks" },
          { href: "/app/apps/containers", label: "Containers" },
          { href: "/app/apps/registries", label: "Registries" },
        ],
      },
      {
        path: "/updates",
        label: "Updates",
        count: 0,
        bad: waiting.security > 0,
        menu: [
          { href: "/app/updates", label: "Overview", sub: waiting.servers ? `${waiting.servers} ${waiting.servers === 1 ? "machine" : "machines"}` : "Up to date", tone: waiting.security ? "bad" : waiting.servers ? "warn" : "ok" },
          { href: "/app/updates/schedule", label: "Schedule" },
          { href: "/app/updates/history", label: "History" },
          ...(behind.length ? [{ head: "Machines waiting" } as Item, ...behind.slice(0, 6).map((d): Item => ({ href: serverHref(d.id), label: d.name, sub: d.updates!.security ? `${d.updates!.security} security` : d.updates!.pending ? `${d.updates!.pending} waiting` : "restart needed", tone: d.updates!.security ? "bad" : "warn" }))] : []),
        ],
      },
      {
        path: "/updates/security",
        label: "Security",
        count: 0,
        bad: securityRed,
        menu: [
          { href: "/app/updates/security", label: "Check-ups and weaknesses" },
          { href: "/app/settings/security/opsdesk", label: "OpsDesk itself" },
          { href: "/app/settings/security", label: "Signing in" },
        ],
      },
      {
        path: "/files",
        label: "Files",
        count: 0,
        bad: false,
        menu: [
          { href: "/app/files", label: "Machines" },
          { href: "/app/files/s3", label: "Cloud storage", sub: "S3" },
        ],
      },
      {
        path: "/backups",
        label: "Backups",
        count: 0,
        bad: backupsRed,
        menu: [
          { href: "/app/backups", label: "Backups" },
          { href: "/app/backups/places", label: "Where they go" },
          { href: "/app/backups/history", label: "History" },
        ],
      },
      { path: "/passwords", label: "Passwords", count: 0, bad: false, menu: [] },
      {
        path: "/activity",
        label: "Activity",
        count: 0,
        bad: false,
        menu: [
          { href: "/app/activity", label: "Timeline" },
          { href: "/app/ask", label: "Ask and audits" },
        ],
      },
      {
        path: "/settings",
        label: "Settings",
        count: 0,
        bad: false,
        menu: [...parts.map((p): Item => ({ href: `/app${p.path}`, label: p.label, sub: p.state.label, tone: p.state.tone })), "-", { href: "/app/settings", label: "All settings" }],
      },
    ];
  }, [devices, network, services, items, settings, pveHosts, backupsRed]);
}

function TabMenu({ tab, current }: { tab: Tab; current: boolean }) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useDismiss(box, open, () => setOpen(false));
  const path = usePath();
  const href = "/app" + (tab.path === "/" ? "" : tab.path === "/files" ? filesHome(path) : tab.path);
  return (
    <div class="tab" ref={box} onClick={(e) => (e.target as HTMLElement).closest(".menu a") && setOpen(false)}>
      <a href={href} class={current ? "on" : ""} aria-current={current ? "page" : undefined}>
        {tab.label}
        {tab.count > 0 && <span class="tab-count" aria-label={`${tab.count} need a look`} title={`${tab.count} need a look`}>{tab.count}</span>}
        {tab.count === 0 && tab.bad && <span class="n bad" role="img" aria-label="Needs attention" title="Needs attention" />}
      </a>
      {tab.menu.length > 0 && (
        <button type="button" class="tab-more" aria-label={`${tab.label} menu`} aria-expanded={open} onClick={() => setOpen(!open)}>
          <ChevronDown size={14} aria-hidden="true" />
        </button>
      )}
      {open && (
        <div class="menu" role="menu">
          {tab.menu.map((it, i) =>
            it === "-" ? (
              <hr key={i} />
            ) : "head" in it ? (
              <p key={i}>{it.head}</p>
            ) : (
              <a key={it.href} href={it.href}>
                <span>{it.label}</span>
                {it.tone && it.sub ? <St tone={it.tone}>{it.sub}</St> : it.sub ? <span class="s">{it.sub}</span> : <span />}
              </a>
            ),
          )}
        </div>
      )}
    </div>
  );
}

// The aggregate health, always in view: the same count as on Home, a click to the findings.
function HealthPill() {
  const { headline, items } = useAttention();
  if (!headline) return null;
  const active = items.filter((i) => !i.dismissed);
  const crit = active.filter((i) => i.severity === "critical").length;
  const label = active.length ? `${active.length} need you` : "All good";
  return (
    <a class={`hp ${crit ? "bad" : active.length ? "warn" : ""}`} href="/app" aria-label={`Health: ${label}`}>
      {label}
    </a>
  );
}

/** Phone and tablet: Home, VPN, Devices, Updates, and More, which holds the rest in the menu's order. */
function PhoneBar({ place, onAdd, places }: { place: Place; onAdd: boolean; places: Place[] }) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLElement>(null);
  useDismiss(box, open, () => setOpen(false));
  const path = usePath();
  const link = (p: Place) => {
    const Icon = PLACE_ICONS[p.path as keyof typeof PLACE_ICONS];
    return (
      <a key={p.path} href={"/app" + (p.path === "/" ? "" : p.path === "/files" ? filesHome(path) : p.path)} aria-current={p === place && !onAdd ? "page" : undefined} onClick={() => setOpen(false)}>
        <Icon size={20} strokeWidth={1.75} aria-hidden="true" />
        <span>{p.label}</span>
      </a>
    );
  };
  const main = places.filter((p) => BAR.includes(p.path));
  const rest = places.filter((p) => !BAR.includes(p.path));
  return (
    <nav class="tabbar" aria-label="Places (phone)" ref={box}>
      {main.map(link)}
      <button type="button" aria-expanded={open} class={rest.includes(place) && !onAdd ? "on" : ""} onClick={() => setOpen(!open)}>
        <Menu size={20} strokeWidth={1.75} aria-hidden="true" />
        <span>More</span>
      </button>
      {open && <div class="more-sheet">{rest.map(link)}</div>}
    </nav>
  );
}

export function ModeToggle() {
  const [mode, setMode] = useMode();
  return (
    <div class="mseg" role="group" aria-label="Mode">
      {(["daily", "admin"] as const).map((m) => (
        <button type="button" key={m} aria-pressed={mode === m} onClick={() => setMode(m)}>
          {m === "daily" ? "Daily" : "Admin"}
        </button>
      ))}
    </div>
  );
}

export function App() {
  const path = usePath();
  const [me, setMe] = useState<Session | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    session().then((s) => {
      setMe(s);
      void loadServerScheme();
      startTransfers();
      fetchPagesSoon();
      void keepPush().catch((e) => console.warn("notifications not renewed", e));
    }, (e) => setErr(failText(e)));
  }, []);
  const place = placeFor(path);
  const tabs = useTabs();
  const { hosts: pveHosts } = usePveHosts();
  const [finding, setFinding] = useState(false);
  usePaletteKey(useCallback(() => setFinding((o) => !o), []));
  useEffect(() => {
    const devLeaf = path.startsWith("/devices/") ? decode(path.slice(9).split("/")[0]) : "";
    const leaf = devLeaf === "map" ? "Devices" : devLeaf === "proxmox" ? "Proxmox" : devLeaf || (path === "/add" ? "Add a device" : place.label);
    if (path !== "/terminal") document.title = `${leaf} · ${APP_NAME}`;
  }, [path, place]);
  // One time, on a new server: nothing else works before there is a VPN, so nothing else is shown.
  if (me && !me.vpn_ready) return <Boundary name="setup"><SetupView user={me.user} csrf={me.csrf} /></Boundary>;
  if (!me && !err) return <div class="shell" />;
  if (path === "/terminal") return <Boundary name="terminal"><TerminalPage /></Boundary>;
  return (
    <div class="shell" onClick={onLinkClick}>
      <a class="skip" href="#main">Skip to content</a>
      <header class="topbar">
        <a class="logo" href="/app" aria-label={APP_NAME}><span class="logo-full">{APP_NAME}</span><span class="logo-short">{SHORT_NAME}</span></a>
        <nav class="tabs-nav" aria-label="Places">
          {tabs.map((t) => (
            <TabMenu key={t.path} tab={t} current={t.path === place.path && path !== "/add"} />
          ))}
        </nav>
        <span class="sp" />
        <HealthPill />
        <ModeToggle />
        <TerminalMenu />
        <button type="button" class="tb-btn find" aria-label="Jump to a page or ask (Ctrl+K)" onClick={() => setFinding(true)}>
          <Search size={16} aria-hidden="true" /> <span>Jump to</span> <kbd>Ctrl K</kbd>
        </button>
        <PlusButton path={path} />
      </header>
      <InstallBar />
      <PushBar />
      <StaleNote />
      <Boundary name="progress"><ProgressTray /></Boundary>
      <Modals />
      <main id="main" tabIndex={-1} class={isWide(path) ? "main wide" : "main"}>
        {err && <p class="error" role="alert">{err}</p>}
        <View path={path} />
      </main>
      <footer class="foot">
        <ModeToggle />
        <InstallLink />
        {me ? (me.user && me.user !== "internal" ? `Signed in as ${me.user} · OpsDesk ${me.app_version}` : `OpsDesk ${me.app_version}`) : "…"}
        {me && me.user !== "internal" && (
          <form class="signout" method="post" action="/logout" onSubmit={forgetPlans}>
            <input type="hidden" name="csrf" value={me.csrf} />
            <button class="btn-link">Sign out</button>
          </form>
        )}
      </footer>
      <PhoneBar place={place} onAdd={path === "/add"} places={PLACES.filter((p) => p.path !== "/devices/proxmox" || !!pveHosts?.length)} />
      <Boundary name="palette" reset={finding}><Palette open={finding} onClose={() => setFinding(false)} /></Boundary>
    </div>
  );
}
