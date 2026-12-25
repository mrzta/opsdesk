// The one bridge to the Windows program: chrome.webview exists only inside its WebView2 pages.
import { useEffect, useState } from "preact/hooks";

export type HostSection = "vpn" | "pc" | "";
export type HostInfo = {
  /** The program is a phone app or a PC app. */
  kind: "pc" | "phone";
  /** The local VPN page exists (the program is there). */
  vpn: boolean;
  /** The tunnel is up. */
  up: boolean;
  /** What the local page covers now: "vpn", "pc" or "" (not shown). */
  section: HostSection;
  /** The VPN device this phone is; "" when it is not known. */
  client: string;
  notifications: boolean;
  notificationReason: string;
};

type HostEvent = { data: unknown };
type Webview = {
  postMessage(data: string): void;
  addEventListener?(type: "message", fn: (e: HostEvent) => void): void;
  removeEventListener?(type: "message", fn: (e: HostEvent) => void): void;
};

function webview(): Webview | null {
  const view = (window as unknown as { chrome?: { webview?: Partial<Webview> } }).chrome?.webview;
  if (!view || typeof view.postMessage !== "function") return null;
  return view as Webview;
}

/** True inside the Windows program. */
export function hasHost(): boolean {
  return webview() !== null;
}

/** Send one message to the program; a closing window is not an error. */
export function sendToHost(message: unknown): boolean {
  const view = webview();
  if (!view) return false;
  try {
    view.postMessage(JSON.stringify(message));
    return true;
  } catch {
    return false;
  }
}

/** Hear messages from the program. Returns a stop function. */
export function hearFromHost(fn: (message: unknown) => void): () => void {
  const view = webview();
  if (!view?.addEventListener) return () => {};
  const hear = (e: HostEvent) => {
    try {
      const message = typeof e.data === "string" ? JSON.parse(e.data) : e.data;
      if (message && typeof message === "object") fn(message);
    } catch {
      // A message for another part of the page, or not JSON.
    }
  };
  view.addEventListener("message", hear);
  return () => view.removeEventListener?.("message", hear);
}

let reportedVpn = false;
let reportedUp = false;
let reportedSection: HostSection | null = null;
let reportedNotifications = true;
let reportedNotificationReason = "";
let pressed: HostSection | null = null;
let reportedKind: "pc" | "phone" = "pc";
let reportedClient = "";
let info: HostInfo = { kind: "pc", vpn: false, up: false, section: "", client: "", notifications: true, notificationReason: "" };
const listeners = new Set<() => void>();
let stopWatch: (() => void) | null = null;

function refresh() {
  const section: HostSection = pressed ?? reportedSection ?? "";
  if (info.kind === reportedKind && info.vpn === reportedVpn && info.up === reportedUp && info.section === section &&
      info.client === reportedClient && info.notifications === reportedNotifications && info.notificationReason === reportedNotificationReason) return;
  info = {
    kind: reportedKind, vpn: reportedVpn, up: reportedUp, section, client: reportedClient,
    notifications: reportedNotifications, notificationReason: reportedNotificationReason,
  };
  for (const listener of listeners) listener();
}

function hearHost(message: unknown) {
  const host = (message as { host?: unknown }).host;
  if (!host || typeof host !== "object" || Array.isArray(host)) return;
  const field = host as Record<string, unknown>;
  if (field.kind === "phone") reportedKind = "phone";
  else if (field.kind === "pc") reportedKind = "pc";
  if (typeof field.vpn === "boolean") reportedVpn = field.vpn;
  if (typeof field.up === "boolean") reportedUp = field.up;
  if (typeof field.client === "string") reportedClient = field.client;
  if (typeof field.notifications === "boolean") reportedNotifications = field.notifications;
  if (typeof field.notificationReason === "string") reportedNotificationReason = field.notificationReason;
  if (field.section === "vpn" || field.section === "pc" || field.section === "") {
    reportedSection = field.section;
    pressed = null; // the program's answer is the truth
  }
  refresh();
}

function watchHost() {
  if (stopWatch || !hasHost()) return;
  stopWatch = hearFromHost(hearHost);
}

/** The program's state, kept current in every screen that needs it. */
export function useHost(): HostInfo {
  const [value, setValue] = useState(info);
  useEffect(() => {
    const update = () => setValue(info);
    listeners.add(update);
    watchHost();
    update();
    return () => {
      listeners.delete(update);
    };
  }, []);
  return value;
}

const PHONE_WIDTH = "(max-width: 600px)";

/** The screens show their phone layout now: for a choice made at the moment of a tap. */
export function onPhone(): boolean {
  return matchMedia(PHONE_WIDTH).matches;
}

/** The VPN device this phone is, to mark it in lists; "" in the Windows app, in a browser and above 600 px. */
export function useThisPhone(): string {
  const host = useHost();
  const [narrow, setNarrow] = useState(onPhone);
  useEffect(() => {
    const media = matchMedia(PHONE_WIDTH);
    const update = () => setNarrow(media.matches);
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);
  return host.kind === "phone" && narrow ? host.client : "";
}

/** Ask the program to open the host VPN, highlighting the entry at once. */
export function openVpnSection() {
  if (!hasHost()) return; // a browser has no program to answer
  pressed = "vpn";
  refresh();
  sendToHost({ action: "vpn" });
}

/** Ask the program to open host settings, highlighting Settings at once. */
export function openPcSection() {
  if (!hasHost()) return;
  pressed = "pc";
  refresh();
  sendToHost({ action: "vpn", open: "pc" });
}

export function openNotificationSettings() {
  sendToHost({ action: "notifications" });
}

/** The person went on in the full app: the program takes the local page away. */
export function clearHostSection() {
  if (info.section !== "") sendToHost({ action: "vpn", open: "away" });
  pressed = "";
  refresh();
}
