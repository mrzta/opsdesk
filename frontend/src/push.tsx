// Notifications on this phone or browser. OpsDesk's server sends each alert, encrypted for this device,
// through the push service of the browser's maker; static/sw.js shows it.
import { Bell, X } from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import { ago } from "./format";
import { isApple, isInstalled } from "./install";
import { loadAlerts } from "./store";
import type { AlertsRecord } from "./types";
import { errMessage, op } from "./views/network/common";
import { usePartAction } from "./views/settings/common";

const CLOSED = "opsdesk-push-closed";
const MINE = "opsdesk-push-id"; // this browser's subscription as the server last heard of it
const remembered = (id?: string) => {
  try {
    if (id) localStorage.setItem(MINE, id);
    else if (id === "") localStorage.removeItem(MINE);
    return localStorage.getItem(MINE) ?? "";
  } catch {
    return "";
  }
};
const supported = "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;

const bytes = (b64: string) => Uint8Array.from(atob(b64.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const text = (b: ArrayBuffer | null) => btoa(String.fromCharCode(...new Uint8Array(b ?? new ArrayBuffer(0)))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
/** The id the server gives this browser's subscription. */
async function idOf(sub: PushSubscription) {
  const h = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(sub.endpoint));
  return Array.from(new Uint8Array(h), (x) => x.toString(16).padStart(2, "0")).join("").slice(0, 16);
}
const kind = () => {
  const ua = navigator.userAgent;
  const where = /iPhone/.test(ua) ? "iPhone" : isApple ? "iPad" : /Android/.test(ua) ? "Android" : /Windows/.test(ua) ? "Windows" : /Mac/.test(ua) ? "Mac" : "Linux";
  return `${/SamsungBrowser/.test(ua) ? "Samsung Internet" : /Firefox/.test(ua) ? "Firefox" : /Edg\//.test(ua) ? "Edge" : /Chrome/.test(ua) ? "Chrome" : "Safari"} on ${where}`;
};

/** Why this browser can't, in words that say what to do. "" when it can. */
export function cantPush(): string {
  if (supported && Notification.permission === "denied") return "Notifications for OpsDesk are blocked on this device. Allow them in the browser's settings for this site, then reload.";
  if (supported) return "";
  if (isApple && !isInstalled()) return "On an iPhone or iPad, first add OpsDesk to the Home Screen (Share, then Add to Home Screen), then turn this on in the app.";
  if (!isSecureContext) return "This needs OpsDesk's https address with a valid certificate.";
  return "This browser can't show notifications.";
}

async function subscribe() {
  if ((await Notification.requestPermission()) !== "granted") throw new Error(cantPush() || "Notifications were not allowed.");
  let reg: ServiceWorkerRegistration;
  try {
    await navigator.serviceWorker.register("/sw.js");
    reg = await navigator.serviceWorker.ready;
  } catch (e) {
    throw new Error(`The browser refused OpsDesk's notification script. It needs a certificate the browser trusts. (${errMessage(e)})`);
  }
  const key = bytes((await op<{ key: string }>("alerts.push_key")).key);
  const old = await reg.pushManager.getSubscription();
  if (old && text(old.options.applicationServerKey) !== text(key.buffer)) await old.unsubscribe(); // made for another server
  const sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
  await op("alerts.push_add", { endpoint: sub.endpoint, p256dh: text(sub.getKey("p256dh")), auth: text(sub.getKey("auth")), name: kind() });
  remembered(await idOf(sub));
  await loadAlerts();
}

async function current() {
  if (!supported) return null;
  return (await (await navigator.serviceWorker.getRegistration("/"))?.pushManager.getSubscription()) ?? null;
}

/** Settings, Alerts: the row for notifications, with the devices that get them. */
export function PushRow({ a }: { a: AlertsRecord }) {
  const act = usePartAction(loadAlerts);
  const [here, setHere] = useState("");
  const devices = a.destinations.push.devices;
  useEffect(() => void current().then(async (s) => setHere(s ? await idOf(s) : "")), [devices.length]);
  const on = devices.some((d) => d.id === here);
  const cant = cantPush();
  const last = a.last_delivery;
  const failed = last?.results.find((r) => r.destination === "push" && !r.ok);
  const remove = (id: string, name: string) =>
    act.run(async () => {
      if (id === here) {
        remembered("");
        await (await current())?.unsubscribe();
      }
      await op("alerts.push_remove", { id });
      await loadAlerts();
    }, () => `${name} gets no more notifications.`);
  return (
    <li>
      <div class="dest">
        <span class="who">
          <strong>Notifications</strong>
          <span class="sub">{devices.length ? "On your phone or computer, also when OpsDesk is closed" : "On this device, also when OpsDesk is closed. Not turned on"}</span>
          {failed && !act.error && <span class="sub error" role="status">Last one failed {ago(last!.ts)}: {failed.detail}</span>}
        </span>
        <span class="btn-row">
          {devices.length > 0 && (
            <button type="button" class="btn secondary" disabled={act.busy} onClick={() => void act.run(async () => {
              const r = await op<{ ok: boolean; message: string }>("alerts.test", { destination: "push" });
              await loadAlerts();
              if (!r.ok) throw new Error(r.message.replace(/^push: /, ""));
            }, () => "Test sent. It should arrive in a few seconds.")}>Send test</button>
          )}
          {!on && !cant && <button type="button" class="btn" disabled={act.busy} onClick={() => void act.run(subscribe, () => "This device now gets your alerts.")}>{act.busy ? "Turning on…" : "Turn on here"}</button>}
        </span>
      </div>
      {!on && cant && <p class="muted">{cant}</p>}
      {devices.length > 0 && (
        <ul class="push-devices">
          {devices.map((d) => (
            <li key={d.id}>
              <span>{d.name}{d.id === here && <span class="sub"> · this device</span>}<span class="sub"> · since {ago(d.added)}</span></span>
              <button type="button" class="btn secondary" disabled={act.busy} aria-label={`Turn off for ${d.name}`} onClick={() => void remove(d.id, d.name)}>Turn off</button>
            </li>
          ))}
        </ul>
      )}
      {act.error && <p class="error" role="alert">{act.error}</p>}
      {act.note && <p class="ok-note" role="status">{act.note}</p>}
    </li>
  );
}

/** Once, in the installed app: offer it where someone would expect it. */
export function PushBar() {
  const [state, setState] = useState<"" | "ask" | "busy" | "done">(() => {
    try {
      return supported && isInstalled() && Notification.permission === "default" && localStorage.getItem(CLOSED) !== "1" ? "ask" : "";
    } catch {
      return "";
    }
  });
  const [error, setError] = useState("");
  if (!state) return null;
  const close = () => {
    setState("");
    try {
      localStorage.setItem(CLOSED, "1");
    } catch {
      // private browsing: asked again next time
    }
  };
  return (
    <section class="install" aria-label="Notifications">
      <Bell size={24} aria-hidden="true" />
      <p>
        <strong>{state === "done" ? "Notifications are on" : "Get alerts on this phone"}</strong>
        <span class={error ? "error" : ""}>{error || (state === "done" ? "Choose what you hear about in Settings, Alerts." : "When a server is down, a disk is filling up or an update fails.")}</span>
      </p>
      {state !== "done" && <button type="button" class="bt" disabled={state === "busy"} onClick={async () => {
        setState("busy");
        setError("");
        try {
          await subscribe();
          setState("done");
        } catch (e) {
          setError(errMessage(e));
          setState("ask");
        }
      }}>Turn on</button>}
      <button type="button" class="tb-btn" aria-label={state === "done" ? "Close" : "Not now"} onClick={close}><X size={18} aria-hidden="true" /></button>
    </section>
  );
}

/** The browser may replace a subscription by itself (an update, cleared data): give the server the new one. */
export async function keepPush() {
  const before = remembered();
  if (!supported || !before || Notification.permission !== "granted") return;
  const sub = await current();
  if (!sub || (await idOf(sub)) !== before) await subscribe();
}
