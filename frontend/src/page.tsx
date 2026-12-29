// The whole of OpsDesk: your devices, your exit nodes, and a window with settings.
import { LogOut, Plus, Settings as Gear } from "lucide-preact";
import { useEffect } from "preact/hooks";
import { type Session, signOut } from "./api";
import { readDevices, readLinks, readPeople, usePoll } from "./data";
import { DeviceRow, openAdd } from "./devices";
import { Exits } from "./exits";
import { ask } from "./modal";
import { People } from "./people";
import { Settings } from "./settings";

const openSettings = () => void ask<void>("Settings", () => <Settings />, true);

export function Page({ me, onReach }: { me: Session; onReach: (error: string) => void }) {
  const devices = usePoll(readDevices, 4);
  const links = usePoll(readLinks, 15);
  const people = usePoll(readPeople, 15);
  const reload = () => Promise.all([devices.again(), links.again(), people.again()]);
  useEffect(() => onReach(devices.error && links.error ? devices.error : ""), [devices.error, links.error]);
  const list = devices.data ?? [];
  const online = list.filter((d) => d.online).length;
  return (
    <main class="main">
      <header class="top">
        <h1>
          <Mark />
          OpsDesk VPN
        </h1>
        <button type="button" class="icon" aria-label="Settings" title="Settings" onClick={openSettings}><Gear size={18} aria-hidden="true" /></button>
        {me.user && me.user !== "internal" && (
          <button type="button" class="icon" aria-label="Sign out" title="Sign out" onClick={() => void signOut()}><LogOut size={18} aria-hidden="true" /></button>
        )}
      </header>

      {/* An older server knows no people: then this is not there. */}
      {!people.error && <People people={people.data} reload={reload} />}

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
