// The app frame: the search row, the sidebar and the current screen inside main.
import type { ComponentChildren, ComponentType } from "preact";
import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { Archive, Boxes, Download, Folder, History, Home as HomeIcon, KeyRound, Laptop, Layers, MonitorSmartphone, MoreHorizontal, Search, Settings, Shield, ShieldCheck, Smartphone, X } from "lucide-preact";
import { IN_APP } from "../src/api";
import { onLinkClick } from "../src/router";
import { filesHome } from "../src/views/files/part";
import { usePveHosts } from "../src/views/proxmox/data";
import { APP_NAME } from "../src/brand";
import { needsYou } from "../src/device-groups";
import { useAttention, useDevices, useServices, useStream } from "../src/store";
import { useBackupBad } from "../src/views/backups/data";
import { Screen as Stream } from "./screens/stream";
import { Machine } from "./machine";
import { goHome, openPage, usePlace } from "./nav";
import { PlusButton } from "../src/plus";
import { WebPage } from "./page";
import { screenFor } from "./screens";
import { StatusBar, useShortcuts } from "./screens/shelltools";
import { Version } from "./version";
import { clearHostSection, hasHost, onPhone, openVpnSection, sendToHost, useHost, type HostSection } from "./bridge";
import { Boundary } from "../src/boundary";
import { StaleNote } from "../src/stale";
import "./shell.css";
import "./phone-frame.css";

// The same names in the same order as the website's menu.
const PAGES = [
  { label: "VPN", path: "/network", icon: Shield },
  { label: "Devices", path: "/devices", icon: MonitorSmartphone },
  { label: "Proxmox", path: "/devices/proxmox", icon: Layers }, // only with a Proxmox server
  { label: "Docker", path: "/apps", icon: Boxes },
  { label: "Updates", path: "/updates", icon: Download },
  { label: "Security", path: "/updates/security", icon: ShieldCheck },
  { label: "Files", path: "/files", icon: Folder },
  { label: "Backups", path: "/backups", icon: Archive },
  { label: "Passwords", path: "/passwords", icon: KeyRound },
  { label: "Activity", path: "/activity", icon: History },
];
const SETTINGS = { label: "Settings", path: "/settings", icon: Settings };

/** Which menu item an address belongs to; old addresses light up where their page now lives. */
function menuFor(page: string): string {
  const under = (to: string) => page === to || page.startsWith(to + "/");
  if (under("/updates/security") || under("/settings/security/opsdesk") || under("/security")) return "/updates/security";
  if (under("/stacks") || under("/docker")) return "/apps";
  if (under("/add")) return "/devices";
  if (under("/devices/proxmox")) return "/devices/proxmox";
  if (under("/ask")) return "/activity";
  if (under("/alerts")) return "/settings";
  return [...PAGES, SETTINGS].find((p) => under(p.path))?.path ?? "";
}

export const menuLabel = (page: string) => [...PAGES, SETTINGS].find((p) => p.path === menuFor(page))?.label ?? "Home";

type Sign = { count?: number; dot?: boolean };

function PageLink({ label, path, to = path, icon: Icon, on, count = 0, dot, onLeave }: (typeof PAGES)[number] & Sign & { to?: string; on: boolean; onLeave: () => void }) {
  return (
    <a class={`dk-nav${on ? " on" : ""}`} href={`/app${to}`} title={label} aria-current={on ? "page" : undefined} onClick={onLeave}>
      <Icon size={18} strokeWidth={1.75} aria-hidden="true" />
      <span class="dk-label">{label}</span>
      {count > 0 && <span class="dk-badge" role="img" aria-label={`${count} need you`}>{count}</span>}
      {dot && <span class="dk-navdot" role="img" aria-label="Needs a look" />}
    </a>
  );
}

// The program needs to know when OpsDesk stays out of reach, so the VPN page can carry the
// server line instead of sitting silently over an old page.
const OFFLINE_AFTER_MS = 30_000;

/** What the website adds to the same frame: its own Home, and tools and bars the program does not need. */
export type Site = { Home: ComponentType; tools: ComponentChildren; bars: ComponentChildren; foot: ComponentChildren };

export function Shell({ onSearch, site }: { onSearch: () => void; site?: Site }) {
  const place = usePlace();
  const [more, setMore] = useState(false);
  const [keyboardOpen, setKeyboardOpen] = useState(false);
  const moreRef = useRef<HTMLElement>(null);
  const moreBefore = useRef<HTMLElement | null>(null);
  const moreMarked = useRef(false);
  const moreClosing = useRef(false);
  const { devices } = useDevices();
  const { items } = useAttention();
  const { services } = useServices();
  const { hosts: pveHosts } = usePveHosts();
  const active = items.filter((i) => !i.dismissed);
  const needs = active.length;
  const trouble = devices.filter(needsYou).length;
  const dockerRed = services.some((s) => s.state.tone === "bad") || active.some((i) => i.severity === "critical" && i.target.url.startsWith("/app/apps"));
  const updatesRed = devices.some((d) => d.managed && (d.updates?.security ?? 0) > 0);
  const securityRed = active.some((i) => i.severity === "critical" && i.target.url.includes("/security"));
  const backupsRed = useBackupBad();
  const homeOn = !place.machine && !place.page;
  const Own = screenFor(place.page);
  const host: ReturnType<typeof useHost> = useHost();
  const vpnHost = host.vpn;
  const section: HostSection = host.section;
  const vpnOpen = section !== "";
  const at = section !== "" ? "" : place.machine ? "/devices" : menuFor(place.page);
  const stream = useStream();
  const streamDown = stream.state !== "live" && stream.downSince > 0;
  useEffect(() => {
    if (!hasHost()) return;
    if (!streamDown) {
      sendToHost({ action: "offline", on: false });
      return;
    }
    const wait = Math.max(0, OFFLINE_AFTER_MS - (Date.now() - stream.downSince));
    const timer = setTimeout(() => sendToHost({ action: "offline", on: true }), wait);
    return () => clearTimeout(timer);
  }, [streamDown, stream.downSince, vpnOpen]); // said again when the VPN page is opened later
  useEffect(() => {
    if (hasHost()) sendToHost({ action: "update", do: "state" });
  }, []);
  const lastPlace = useRef(`${place.machine}/${place.tab}/${place.page}`);
  useEffect(() => {
    const key = `${place.machine}/${place.tab}/${place.page}`;
    if (lastPlace.current === key) return;
    lastPlace.current = key;
    clearHostSection();
  }, [place.machine, place.tab, place.page]);
  const leaveVpn = useCallback(() => clearHostSection(), []);
  // The program lays the VPN page over this one, so menus and windows opened here would hide under it.
  useEffect(() => {
    if (!vpnOpen) return;
    const leave = (e: Event) => {
      if (!(e.target as Element | null)?.closest?.("[data-stay]")) clearHostSection();
    };
    document.addEventListener("click", leave, true);
    document.addEventListener("contextmenu", leave, true);
    return () => (document.removeEventListener("click", leave, true), document.removeEventListener("contextmenu", leave, true));
  }, [vpnOpen]);
  // Keys must not go on into the hidden screen.
  useEffect(() => {
    const at = document.activeElement as HTMLElement | null;
    if (vpnOpen && at?.closest(".dk-main")) at.blur();
  }, [vpnOpen]);
  useShortcuts();
  const mainRef = useRef<HTMLElement>(null);
  useEffect(() => {
    if (mainRef.current) mainRef.current.scrollTop = 0;
  }, [place.machine, place.tab, place.page]);
  // On a phone main scrolls as a whole: another screen starts at its top.
  const ownRef = useRef<HTMLElement>(null);
  useEffect(() => {
    if (ownRef.current && onPhone()) ownRef.current.scrollTop = 0;
  }, [Own]);
  useEffect(() => {
    if (!more) return;
    moreBefore.current = document.activeElement as HTMLElement | null;
    const oldOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const closeKey = (event: KeyboardEvent) => event.key === "Escape" && closeMore();
    document.addEventListener("keydown", closeKey);
    const pop = () => {
      moreMarked.current = false;
      moreClosing.current = false;
      setMore(false);
    };
    addEventListener("popstate", pop);
    requestAnimationFrame(() => moreRef.current?.querySelector<HTMLButtonElement>("button")?.focus());
    return () => {
      document.body.style.overflow = oldOverflow;
      document.removeEventListener("keydown", closeKey);
      removeEventListener("popstate", pop);
      moreBefore.current?.focus?.({ preventScroll: true });
    };
  }, [more]);
  useEffect(() => {
    // In the Android app the keyboard makes the whole page shorter, so the tallest height at this width counts.
    const viewport = window.visualViewport;
    let width = 0;
    let tallest = 0;
    const update = () => {
      if (innerWidth !== width) {
        width = innerWidth;
        tallest = 0;
      }
      tallest = Math.max(tallest, innerHeight);
      const typing = !!document.activeElement?.matches("input, textarea, select, [contenteditable]");
      setKeyboardOpen(typing && (viewport?.height ?? innerHeight) < tallest * 0.75);
    };
    update();
    viewport?.addEventListener("resize", update);
    addEventListener("resize", update);
    return () => {
      viewport?.removeEventListener("resize", update);
      removeEventListener("resize", update);
    };
  }, []);

  function openMore() {
    if (moreClosing.current) return;
    moreBefore.current = document.activeElement as HTMLElement | null;
    moreMarked.current = true;
    history.pushState({ ...history.state, opsdeskMore: true }, "");
    setMore(true);
  }

  function closeMore() {
    if (moreClosing.current) return;
    if (moreMarked.current) {
      moreMarked.current = false;
      moreClosing.current = true;
      setTimeout(() => { moreClosing.current = false; }, 350);
      history.back();
      return;
    }
    setMore(false);
  }

  /** From the sheet to a page: its own step in the history goes first, or Back would undo the page instead. */
  function openFromMore(event: Event, path: string) {
    event.preventDefault();
    if (moreClosing.current) return;
    leaveVpn();
    const open = () => (path === "/" ? goHome() : openPage(path));
    if (!moreMarked.current) {
      setMore(false);
      open();
      return;
    }
    moreMarked.current = false;
    moreClosing.current = true;
    addEventListener("popstate", () => setTimeout(open), { once: true });
    history.back();
  }

  // Home, Devices and Updates have their own marks in the bar: More speaks only for what is in its sheet.
  // The Android app opens with its own VPN page: that comes first in the bar, Docker too, and Home is in the sheet.
  const app = !!vpnHost && host.kind === "phone";
  const moreDot = (dockerRed && !app) || securityRed || (needs > 0 && app);
  const hostName = host.kind === "phone" ? "This phone" : "This PC";
  // Proxmox only with a Proxmox server, or while it is open.
  const pages = PAGES.filter((p) => p.path !== "/devices/proxmox" || !!pveHosts?.length || at === p.path);
  const moreItems = pages.filter((p) => p.path !== "/network" && p.path !== "/devices" && p.path !== "/updates" && !(app && p.path === "/apps"));
  const inMore = (app && homeOn && !place.machine) || (!!vpnHost && at === "/network") || at === "/settings" || moreItems.some((p) => p.path === at);

  return (
    <div class={`dk-app${keyboardOpen ? " dk-phone-keyboard" : ""}`} onClick={onLinkClick}>
      <header class="dk-searchbar">
        <button type="button" class="dk-find" onClick={onSearch} aria-label="Search or do something, Ctrl K">
          <Search size={16} aria-hidden="true" />
          <span>Search or do something</span>
          <kbd>Ctrl K</kbd>
        </button>
        {place.page !== "/terminal" && <div class="web dk-plus">{site?.tools}<PlusButton path={place.page} /></div>}
      </header>
      <div class="dk-phone-tools" aria-label="Page tools">
        <button type="button" onClick={onSearch}>
          <Search size={18} aria-hidden="true" />
          <span>Search</span>
        </button>
        {place.page !== "/terminal" && <div class="web"><PlusButton path={place.page} /></div>}
      </div>
      <nav class="dk-phone-nav" aria-label="Main" onClick={onLinkClick}>
        {!app && (
          <a class={homeOn && !vpnOpen ? "on" : ""} href={IN_APP ? "/desktop/#/" : "/app"} aria-current={homeOn && !vpnOpen ? "page" : undefined} onClick={(e) => (e.preventDefault(), leaveVpn(), goHome())}>
            <HomeIcon size={20} strokeWidth={1.75} aria-hidden="true" />
            <span>Home</span>
            {needs > 0 && <b class="dk-badge" role="img" aria-label={`${needs} need you`}>{needs}</b>}
          </a>
        )}
        {vpnHost ? (
          <button type="button" class={section === "vpn" ? "on" : ""} data-stay aria-current={section === "vpn" ? "page" : undefined} onClick={openVpnSection}>
            {app ? <Shield size={20} strokeWidth={1.75} aria-hidden="true" /> : <Laptop size={20} strokeWidth={1.75} aria-hidden="true" />}
            <span>{app ? "VPN" : hostName}</span>
            {!app && <small>{host.up ? "VPN on" : "VPN off"}</small>}
          </button>
        ) : (
          <a class={at === "/network" ? "on" : ""} href="/app/network" onClick={leaveVpn} aria-current={at === "/network" ? "page" : undefined}>
            <Shield size={20} strokeWidth={1.75} aria-hidden="true" />
            <span>VPN</span>
          </a>
        )}
        <a class={at === "/devices" ? "on" : ""} href="/app/devices" onClick={leaveVpn} aria-current={at === "/devices" ? "page" : undefined}>
          <MonitorSmartphone size={20} strokeWidth={1.75} aria-hidden="true" />
          <span>Devices</span>
          {trouble > 0 && <b class="dk-badge" role="img" aria-label={`${trouble} need you`}>{trouble}</b>}
        </a>
        {app && (
          <a class={at === "/apps" ? "on" : ""} href="/app/apps" onClick={leaveVpn} aria-current={at === "/apps" ? "page" : undefined}>
            <Boxes size={20} strokeWidth={1.75} aria-hidden="true" />
            <span>Docker</span>
            {dockerRed && <i class="dk-navdot" role="img" aria-label="Needs a look" />}
          </a>
        )}
        <a class={at === "/updates" ? "on" : ""} href="/app/updates" onClick={leaveVpn} aria-current={at === "/updates" ? "page" : undefined}>
          <Download size={20} strokeWidth={1.75} aria-hidden="true" />
          <span>Updates</span>
          {updatesRed && <i class="dk-navdot" role="img" aria-label="Needs a look" />}
        </a>
        <button type="button" class={more || (inMore && !vpnOpen) ? "on" : ""} aria-haspopup="dialog" aria-expanded={more} onClick={more ? closeMore : openMore}>
          <MoreHorizontal size={20} strokeWidth={1.75} aria-hidden="true" />
          <span>More</span>
          {moreDot && <i class="dk-navdot" role="img" aria-label="Needs a look" />}
        </button>
      </nav>
      {more && (
        <div class="dk-phone-more-backdrop" role="presentation" onClick={(event) => event.target === event.currentTarget && closeMore()}>
          <section ref={moreRef} class="dk-phone-sheet" role="dialog" aria-modal="true" aria-label="More">
            <header><strong>More</strong><button type="button" aria-label="Close" onClick={closeMore}><X size={20} /></button></header>
            {app && (
              <a class={homeOn && !vpnOpen ? "on" : undefined} href="/app" aria-current={homeOn && !vpnOpen ? "page" : undefined} onClick={(event) => openFromMore(event, "/")}>
                <HomeIcon size={18} aria-hidden="true" /><span>Overview</span>
                {needs > 0 && <b class="dk-badge" role="img" aria-label={`${needs} need you`}>{needs}</b>}
              </a>
            )}
            {vpnHost && (
              <a class={at === "/network" ? "on" : undefined} href="/app/network" aria-current={at === "/network" ? "page" : undefined} onClick={(event) => openFromMore(event, "/network")}>
                <Shield size={18} aria-hidden="true" /><span>{app ? "VPN server" : "VPN"}</span>
              </a>
            )}
            {moreItems.map((p) => (
              <a key={p.path} class={at === p.path ? "on" : undefined} href={`/app${p.path}`} aria-current={at === p.path ? "page" : undefined} onClick={(event) => openFromMore(event, p.path)}>
                <p.icon size={18} aria-hidden="true" /><span>{p.label}</span>
                {((p.path === "/apps" && dockerRed) || (p.path === "/updates/security" && securityRed)) && <i class="dk-navdot" role="img" aria-label="Needs a look" />}
              </a>
            ))}
            <a class={section === "pc" || at === "/settings" ? "on" : undefined} href="/app/settings" aria-current={section === "pc" || at === "/settings" ? "page" : undefined} onClick={(event) => openFromMore(event, "/settings")}><Settings size={18} aria-hidden="true" /><span>Settings</span></a>
            <div class="dk-phone-status"><StatusBar onNavigate={openFromMore} /></div>
            <Version />
            {site && <div class="web dk-sitefoot">{site.foot}</div>}
          </section>
        </div>
      )}
      {site && <div class="web dk-bars">{site.bars}</div>}
      <div class="dk-body">
        <nav class="dk-side" aria-label="Main">
          <p class="dk-brand">{APP_NAME}</p>
          <a class={`dk-nav${homeOn && !vpnOpen ? " on" : ""}`} href={IN_APP ? "/desktop/#/" : "/app"} title="Home" aria-current={homeOn && !vpnOpen ? "page" : undefined} onClick={(e) => (e.preventDefault(), leaveVpn(), goHome())}>
            <HomeIcon size={18} strokeWidth={1.75} aria-hidden="true" />
            <span class="dk-label">Home</span>
            {needs > 0 && <span class="dk-badge">{needs}</span>}
          </a>
          {pages.map((p) => (
            <PageLink
              key={p.path}
              {...p}
              to={p.path === "/files" ? filesHome(place.page) : p.path}
              on={at === p.path}
              onLeave={leaveVpn}
              count={p.path === "/devices" ? trouble : 0}
              dot={(p.path === "/apps" && dockerRed) || (p.path === "/updates" && updatesRed) || (p.path === "/updates/security" && securityRed) || (p.path === "/backups" && backupsRed)}
            />
          ))}
          <div class="dk-sidefoot">
            {vpnHost && (
              <button type="button" class={`dk-nav${section === "vpn" ? " on" : ""}`} title={`${hostName} · ${host.up ? "VPN on" : "VPN off"}`} data-stay aria-current={section === "vpn" ? "page" : undefined} onClick={openVpnSection}>
                {host.kind === "phone" ? <Smartphone size={18} strokeWidth={1.75} aria-hidden="true" /> : <Laptop size={18} strokeWidth={1.75} aria-hidden="true" />}
                <span class="dk-label">{hostName}</span>
                <span class="dk-pcstate">{host.up ? "VPN on" : "VPN off"}</span>
              </button>
            )}
            <PageLink {...SETTINGS} on={section === "pc" || at === "/settings"} onLeave={leaveVpn} />
            <Version />
            {site && <div class="web dk-sitefoot">{site.foot}</div>}
          </div>
        </nav>
        {vpnOpen && (
          <main class="dk-main" aria-label={host.kind === "phone" ? (section === "pc" ? "This phone settings" : "This phone's VPN") : (section === "pc" ? "This PC" : "This PC's VPN")}>
            <p>{host.kind === "phone"
              ? (section === "pc" ? "This phone settings open here. If this stays empty, close the app and open it again." : "This phone's VPN opens here.")
              : (section === "pc" ? "This PC settings open here. If this stays empty, close the window and open it again from the icon next to the clock." : "This PC's VPN opens here. If this stays empty, right-click the OpsDesk icon next to the clock: Connect and Disconnect are there too.")}</p>
          </main>
        )}
        {/* The screen underneath is only hidden: a terminal and typed forms are still there afterwards. */}
        {Own ? (
          <main class="dk-main dk-own" id="main" tabIndex={-1} ref={ownRef} hidden={vpnOpen}><Boundary name="screen" reset={place.page}><Own path={place.page} /></Boundary></main>
        ) : place.page ? (
          <WebPage path={place.page} hidden={vpnOpen} />
        ) : (
          <main class="dk-main" aria-label={place.machine ? "Machine" : "Home"} ref={mainRef} hidden={vpnOpen}>
            <Boundary name={place.machine ? "machine" : "home"} reset={`${place.machine}/${place.tab}`}>
              {place.machine ? <Machine id={place.machine} tab={place.tab} open={place.open} /> : site ? <site.Home /> : <Stream />}
            </Boundary>
          </main>
        )}
      </div>
      <StaleNote />
      <Boundary name="status bar"><StatusBar /></Boundary>
    </div>
  );
}
