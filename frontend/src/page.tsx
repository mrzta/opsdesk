// The whole of OpsDesk: your devices, your exit nodes, and a window with settings.
import { Laptop, LogOut, Plus, Settings as Gear, Smartphone } from "lucide-preact";
import { useEffect } from "preact/hooks";
import { type Session } from "./api";
import { APP_NAME } from "./brand";
import { openVpnSection, useHost } from "./bridge";
import { readDevices, readLinks, usePoll } from "./data";
import { DeviceRow, openAdd } from "./devices";
import { Exits } from "./exits";
import { ask } from "./modal";
import { Settings } from "./settings";
import { AppUpdate } from "./update";

export function openSettings(passkey = false) {
  void ask<void>("Settings", () => <Settings passkey={passkey} />, true);
}

export function Page({ me, onReach }: { me: Session; onReach: (error: string) => void }) {
  const devices = usePoll(readDevices, 4);
  const links = usePoll(readLinks, 15);
  const host = useHost();
  const reload = () => Promise.all([devices.again(), links.again()]);
  useEffect(() => {
    // The Android app opens this address to add a passkey for the phone.
    if (!location.pathname.endsWith("/settings/security")) return;
    openSettings(new URLSearchParams(location.search).get("add") === "passkey");
    history.replaceState(null, "", location.pathname.replace(/\/settings\/security$/, ""));
  }, []);
  useEffect(() => onReach(devices.error && links.error ? devices.error : ""), [devices.error, links.error]);
  const list = devices.data ?? [];
  const online = list.filter((d) => d.online).length;
  const HostIcon = host.kind === "phone" ? Smartphone : Laptop;
  return (
    <main class="main">
      <header class="top">
        <h1>
          <Mark />
          {APP_NAME}
        </h1>
        {host.vpn && (
          <button type="button" class="btn secondary" onClick={openVpnSection}>
            <HostIcon size={16} aria-hidden="true" />
            {host.kind === "phone" ? "This phone" : "This PC"}: {host.up ? "on" : "off"}
          </button>
        )}
        <button type="button" class="icon" aria-label="Settings" title="Settings" onClick={() => openSettings()}><Gear size={18} aria-hidden="true" /></button>
        {me.user && me.user !== "internal" && (
          <form method="post" action="/logout">
            <input type="hidden" name="csrf" value={me.csrf} />
            <button class="icon" aria-label="Sign out" title="Sign out"><LogOut size={18} aria-hidden="true" /></button>
          </form>
        )}
      </header>
      <AppUpdate />

      <section class="card" aria-labelledby="devices">
        <header>
          <h2 id="devices">Devices</h2>
          {devices.data && <span class="muted">{online} of {list.length} online</span>}
          <button type="button" class="btn" onClick={() => openAdd(reload)}><Plus size={16} aria-hidden="true" />Add</button>
        </header>
        {devices.error && <p class="error pad" role="alert">{devices.error}</p>}
        {links.error && <p class="error pad" role="alert">Exit nodes: {links.error}</p>}
        {!devices.data && !devices.error && <p class="muted pad" role="status">Loading…</p>}
        {devices.data && !list.length && (
          <div class="empty">
            <p>No devices yet.</p>
            <button type="button" class="btn" onClick={() => openAdd(reload)}><Plus size={16} aria-hidden="true" />Add your first device</button>
          </div>
        )}
        <ul class="rows">
          {list.map((d) => <DeviceRow key={d.name} d={d} links={links.data} reload={reload} />)}
        </ul>
      </section>

      <Exits links={links.data} shown={Object.fromEntries(list.map((d) => [d.name, d.display]))} reload={reload} />
    </main>
  );
}

function Mark() {
  return (
    <svg class="mark" viewBox="0 0 24 24" aria-hidden="true">
      <path d="M12 2 4 5v6c0 5.2 3.4 9.4 8 11 4.6-1.6 8-5.8 8-11V5z" />
      <path d="m8.5 12 2.5 2.5 4.5-5" />
    </svg>
  );
}
