// The windows about one device: its setup, its name and end, turning off, removing, and what it shares.
import { ChevronRight, Download, Link, MonitorSmartphone, QrCode, Router, SquareTerminal } from "lucide-preact";
import type { VNode } from "preact";
import { useEffect, useState } from "preact/hooks";
import { CopyButton, Said, useAct } from "./act";
import { ApiFailure, call, fetchRaw, read, save } from "./api";
import { confirmed } from "./confirm-you";
import { type Device, ends, type Person, readPeople, useRead } from "./data";
import { failText } from "./crash";
import { openInvite } from "./invite";
import { ask } from "./modal";
import { openAddPerson, openAnother } from "./people-windows";

type Reload = () => Promise<unknown>;
type Named = { name: string; display: string };

// ---- what it offers to share

/** The PC asks in its app; who may reach its network is decided here. */
function Share({ d, reload, close }: { d: Device; reload: Reload; close: () => void }) {
  const act = useAct(reload);
  const share = d.share!;
  const [all, setAll] = useState(share.all);
  const [taken, setTaken] = useState(false); // another device shares a network with the same addresses
  const answer = async (on: boolean, how: "" | "instead" | "both" = "") => (await act.run(async () => {
    try {
      return await call("clients.share_lan", { name: d.name, net: share.net, on, all: on && all, instead: how === "instead", both: how === "both" });
    } catch (e) {
      setTaken(e instanceof ApiFailure && e.error.code === "same_network");
      throw e;
    }
  }, () => "")) && close();
  return (
    <div class="flow">
      <p>{d.display} is on the network <strong>{share.net}</strong>. When you allow this, other devices reach what is there, like a printer or a disk, also from far away.</p>
      <Said act={act} />
      <fieldset class="choices">
        <legend>Who may reach it?</legend>
        <label><input type="radio" name="who" checked={!all} onChange={() => setAll(false)} /><span><strong>{d.person ? `Only the devices of ${d.person}` : "Only devices without an owner"}</strong><small>Nobody else on this VPN.</small></span></label>
        <label><input type="radio" name="who" checked={all} onChange={() => setAll(true)} /><span><strong>Everybody</strong><small>All people and devices on this VPN.</small></span></label>
      </fieldset>
      <div class="btn-row">
        <button type="button" class="btn" disabled={act.busy} onClick={() => void answer(true)}>{act.busy ? "Saving…" : share.state === "on" ? "Save" : "Allow"}</button>
        {taken && <button type="button" class="btn" disabled={act.busy} onClick={() => void answer(true, "both")}>Same place: both share it</button>}
        {taken && <button type="button" class="btn secondary" disabled={act.busy} onClick={() => void answer(true, "instead")}>Only this one</button>}
        <button type="button" class={share.state === "on" ? "btn danger" : "btn secondary"} disabled={act.busy} onClick={() => void answer(false)}>{share.state === "on" ? "Stop sharing" : "Do not allow"}</button>
      </div>
    </div>
  );
}
export const openShare = (d: Device, reload: Reload) => void ask<void>(d.share?.state === "on" ? `Network that ${d.display} shares` : `Let ${d.display} share its network?`, (close) => <Share d={d} reload={reload} close={() => close()} />);

/** The PC offers it in its app; whether the internet of other devices may leave from it is decided here. */
function ExitNode({ d, reload, close }: { d: Device; reload: Reload; close: () => void }) {
  const act = useAct(reload);
  const on = d.share?.exit === "on";
  const answer = async (yes: boolean) => (await act.run(() => call("clients.exit_node", { name: d.name, on: yes }), () => "")) && close();
  return (
    <div class="flow">
      <p>As an exit node, {d.display} sends the internet traffic of other devices out through its own connection. Websites then see the address of that place. Which devices use it, you choose yourself.</p>
      <p class="muted">It carries only internet traffic, not the network it is on. It has to stay on and connected.</p>
      <Said act={act} />
      <div class="btn-row">
        {!on && <button type="button" class="btn" disabled={act.busy} onClick={() => void answer(true)}>{act.busy ? "Saving…" : "Allow"}</button>}
        <button type="button" class={on ? "btn danger" : "btn secondary"} disabled={act.busy} onClick={() => void answer(false)}>{on ? "Stop being an exit node" : "Do not allow"}</button>
      </div>
    </div>
  );
}
export const openExitNode = (d: Device, reload: Reload) => void ask<void>(d.share?.exit === "on" ? `${d.display} is an exit node` : `Let ${d.display} be an exit node?`, (close) => <ExitNode d={d} reload={reload} close={() => close()} />);

// ---- setting it up

type Way = { icon: VNode; title: string; text: string; run: () => void };

/** A few ways to do something, one below the other. */
const Ways = ({ items, close }: { items: Way[]; close: () => void }) => (
  <ul class="ways">
    {items.map((i) => (
      <li key={i.title}>
        <button type="button" onClick={() => (close(), i.run())}>
          {i.icon}<span><strong>{i.title}</strong><small>{i.text}</small></span><ChevronRight size={16} aria-hidden="true" />
        </button>
      </li>
    ))}
  </ul>
);

export const openSetup = (d: Named) => void ask<void>(`Set up ${d.display} again`, (close) => (
  <Ways close={() => close()} items={[
    { icon: <QrCode size={20} aria-hidden="true" />, title: "Code or file", text: "For the WireGuard app: scan it, or load the file.", run: () => openQr(d) },
    { icon: <Link size={20} aria-hidden="true" />, title: "Link that works once", text: "Send it to whoever has the device.", run: () => openInvite({ name: d.name, display: d.display }) },
    { icon: <SquareTerminal size={20} aria-hidden="true" />, title: "Code for the Windows app", text: "Connects the OpsDesk app on a PC as this device.", run: () => openPcCode(d) },
  ]} />
));

const fileOf = (name: string) => `/api/v1/files/clients/${encodeURIComponent(name)}`;

function Qr({ d, why }: { d: Named; why?: string }) {
  const act = useAct();
  const [svg, setSvg] = useState("");
  const [error, setError] = useState("");
  // Both hold the device's key, so the server asks who is there when that was not shown for ten minutes.
  useEffect(() => {
    confirmed(() => fetchRaw(`${fileOf(d.name)}/qr.svg`, {}, (r) => r.text())).then(setSvg, (e) => setError(failText(e)));
  }, [d.name]);
  const download = () => act.run(() => confirmed(() => fetchRaw(`${fileOf(d.name)}/config`, {}, (r) => r.blob())), (file) => (save(file, `${d.name}.conf`), ""));
  if (error) return <p class="error" role="alert">{error}</p>;
  return (
    <div class="flow">
      <p>{why ?? "Install the WireGuard app on the device. Tap + there, then scan this code or open the file."}</p>
      {svg ? <img class="qr" src={`data:image/svg+xml,${encodeURIComponent(svg)}`} alt={`QR code of ${d.display}`} /> : <div class="qr wait" role="status" aria-label="Loading" />}
      <Said act={act} />
      <div class="btn-row middle"><button type="button" class="btn" disabled={act.busy} onClick={() => void download()}><Download size={16} aria-hidden="true" />Download the file</button></div>
      <p class="muted">Whoever has this code or file can use your VPN as this device.</p>
      {!why && <p class="muted">An Android phone or a PC? Use the OpsDesk app there: invite its person instead. The app can connect to an exit node by itself, so this server never sees its traffic.</p>}
    </div>
  );
}
export const openQr = (d: Named, why?: string) => void ask<void>(`Set up ${d.display}`, () => <Qr d={d} why={why} />);

/** A code for the Windows app, used once within 15 minutes. */
function PcCode({ d, close }: { d: Named; close: () => void }) {
  const act = useAct();
  const [totp, setTotp] = useState(true);
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [made, setMade] = useState<{ pc_code: string; address: string } | null>(null);
  useEffect(() => {
    read<{ totp_enabled: boolean }>("security.view").then((r) => setTotp(r.totp_enabled), () => {}); // the server checks it anyway
  }, []);
  if (!totp) return <p>Turn on two-factor sign-in under Settings, Sign-in first.</p>;
  if (made)
    return (
      <div class="flow">
        <p>Type these in the app on the PC. The code works once, for 15 minutes.</p>
        <div class="boxed"><span>Server address</span><p class="mono box">{made.address}</p></div>
        <div class="boxed"><span>One-time code</span><p class="mono box">{made.pc_code}</p></div>
        <div class="btn-row"><CopyButton text={made.pc_code} label="Copy the code" primary /><button type="button" class="btn secondary" onClick={close}>Done</button></div>
      </div>
    );
  return (
    <form class="form" onSubmit={async (e) => {
      e.preventDefault();
      const r = await act.run(() => call<{ pc_code: string; address: string }>("clients.pc_code", { name: d.name, password, code }), () => "");
      if (r) setMade(r);
    }}>
      <p class="muted">The app makes a key of its own, which never leaves the PC. The device's old key stops working once the new one does.</p>
      <Said act={act} />
      <label class="field"><span>Your password</span><input type="password" autoComplete="current-password" required value={password} onInput={(e) => setPassword(e.currentTarget.value)} /></label>
      <label class="field"><span>Two-factor code</span><input autoComplete="one-time-code" maxLength={19} required value={code} onInput={(e) => setCode(e.currentTarget.value)} /></label>
      <div class="btn-row"><button class="btn" disabled={act.busy}>Make a code</button></div>
    </form>
  );
}
const openPcCode = (d: Named) => void ask<void>(`Windows app on ${d.display}`, (close) => <PcCode d={d} close={() => close()} />);

// ---- its name and its end

/** Its name, and until when it may connect. One whose time is up gets a new end here, and is turned on with it. */
function Edit({ d, reload, close }: { d: Device; reload: Reload; close: () => void }) {
  const act = useAct(reload);
  const [name, setName] = useState(d.display);
  const [end, setEnd] = useState(d.expiry.state === "active" ? "keep" : "never");
  const [date, setDate] = useState("");
  const over = d.expiry.state === "expired";
  async function save(e: Event) {
    e.preventDefault();
    const r = await act.run(async () => {
      if (name.trim() !== d.display) await call("clients.rename", { name: d.name, display_name: name.trim() === d.name ? "" : name.trim() });
      if (end === "keep") return true;
      const expiry = end === "at" ? { expiry: "at", at: `${date}T23:59` } : { expiry: end };
      if (over) await call("clients.enable", { name: d.name, ...expiry }); // turning it on asks for a new end
      else if (end !== "never" || d.expiry.state === "active") await call("clients.set_expiry", { name: d.name, ...expiry });
      return true;
    }, () => "");
    if (r) close();
  }
  return (
    <form class="form" onSubmit={save}>
      {over && <p>The access of {d.display} has ended, so it is turned off. Saving turns it on again.</p>}
      <Said act={act} />
      <label class="field"><span>Name</span><input value={name} maxLength={40} required onInput={(e) => setName(e.currentTarget.value)} /></label>
      <label class="field">
        <span>Access ends</span>
        <select value={end} onChange={(e) => setEnd(e.currentTarget.value)}>
          {d.expiry.state === "active" && <option value="keep">{ends(d)}, as now</option>}
          <option value="never">Never</option>
          <option value="1d">In a day</option>
          <option value="7d">In a week</option>
          <option value="30d">In 30 days</option>
          <option value="at">On a date…</option>
        </select>
      </label>
      {end === "at" && <label class="field"><span>Last day</span><input type="date" required value={date} onInput={(e) => setDate(e.currentTarget.value)} /></label>}
      <div class="btn-row">
        <button class="btn" disabled={act.busy || !name.trim()}>{act.busy ? "Saving…" : over ? "Save and turn on" : "Save"}</button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}
export const openEdit = (d: Device, reload: Reload) => void ask<void>(d.expiry.state === "expired" ? `Turn on ${d.display} again` : `Name and end of access`, (close) => <Edit d={d} reload={reload} close={() => close()} />);

// ---- turning it off, and removing it

/** Off here means the server refuses the device, which is not the same as disconnecting it. */
function TurnOff({ d, reload, close }: { d: Device; reload: Reload; close: () => void }) {
  const act = useAct(reload);
  if (d.this_device)
    return (
      <div class="flow">
        <p>You are using {d.display} right now. Turned off here, it would lose the VPN and could not turn itself on again.</p>
        <p>To stop using the VPN, disconnect in the app on this device.</p>
        <div class="btn-row"><button type="button" class="btn secondary" onClick={close}>Close</button></div>
      </div>
    );
  return (
    <div class="flow">
      <p>The server refuses this device until you turn it on again here. If all its internet traffic goes through the VPN, it has no internet until someone disconnects on the device itself.</p>
      <Said act={act} />
      <div class="btn-row">
        <button type="button" class="btn danger" disabled={act.busy} onClick={async () => (await act.run(() => call("clients.disable", { name: d.name }), () => "")) && close()}>{act.busy ? "Turning off…" : "Turn off"}</button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={close}>Cancel</button>
      </div>
    </div>
  );
}
export const openTurnOff = (d: Device, reload: Reload) => void ask<void>(d.this_device ? "This is the device you are using" : `Turn off ${d.display}?`, (close) => <TurnOff d={d} reload={reload} close={() => close()} />);

function Remove({ d, reload, close }: { d: Named & { this_device?: boolean }; reload: Reload; close: () => void }) {
  const act = useAct(reload);
  const [left, setLeft] = useState<string[]>([]);
  async function remove() {
    const r = await act.run(() => call<{ warnings: string[] }>("clients.remove", { name: d.name, confirm: d.name }), () => "");
    if (!r) return;
    if (r.warnings?.length) setLeft(r.warnings);
    else close();
  }
  if (left.length)
    return <div class="flow"><p>{d.display} is removed. Please note:</p>{left.map((x) => <p key={x}>{x}</p>)}<div class="btn-row"><button type="button" class="btn" onClick={close}>OK</button></div></div>;
  return (
    <div class="flow">
      {d.this_device && <p class="warn">You are using this device right now. It loses the VPN at once, and this page with it. Disconnect the VPN on it afterwards, or it has no internet.</p>}
      <p>Its key stops working right away and can't be brought back. To use the device again, add it as a new one.</p>
      <Said act={act} />
      <div class="btn-row">
        <button type="button" class="btn danger" disabled={act.busy} onClick={() => void remove()}>{act.busy ? "Removing…" : "Remove"}</button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={close}>Cancel</button>
      </div>
    </div>
  );
}
export const openRemove = (d: Named & { this_device?: boolean }, reload: Reload) => void ask<void>(`Remove ${d.display}?`, (close) => <Remove d={d} reload={reload} close={() => close()} />);

// ---- a new one

/** The server's own short name for a device: up to 15 letters, digits, dots and dashes. */
export const shortName = (typed: string) =>
  typed.normalize("NFKD").replace(/\p{M}/gu, "").replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^[^A-Za-z0-9]+|-+$/g, "").slice(0, 15).replace(/-+$/, "");

/** Which app will run on it decides the rest: ours signs in as a person, the WireGuard app gets a code. */
export const openAddDevice = (people: Person[], reload: Reload) => void ask<void>("Add a device", (close) => (
  <div class="flow">
    <p class="muted">Which app will it use?</p>
    <Ways close={() => close()} items={[
      { icon: <MonitorSmartphone size={20} aria-hidden="true" />, title: "OpsDesk app", text: "Android phone or tablet, Windows PC, Ubuntu or Debian. A person signs in on it.", run: () => openWhose(people, reload) },
      { icon: <Router size={20} aria-hidden="true" />, title: "WireGuard app", text: "iPhone, iPad, Mac, router and everything else. It gets a code or a file.", run: () => openAdd(reload) },
    ]} />
  </div>
));

/** Its person: somebody who is here already, or a new one. */
function openWhose(people: Person[], reload: Reload) {
  const here = people.filter((p) => p.on);
  if (!here.length) return openAddPerson(reload);
  void ask<void>("Whose device is it?", (close) => {
    const go = (then: () => void) => (close(), then());
    return (
      <form class="form" onSubmit={(e) => {
        e.preventDefault();
        const name = new FormData(e.currentTarget).get("person");
        const p = here.find((x) => x.name === name);
        go(() => (p ? openAnother(p) : openAddPerson(reload)));
      }}>
        <label class="field">
          <span>Person</span>
          <select name="person">
            {here.map((p) => <option key={p.name} value={p.name}>{p.name}</option>)}
            <option value="">Somebody new…</option>
          </select>
        </label>
        <div class="btn-row"><button class="btn">Next</button></div>
      </form>
    );
  });
}

function Add({ reload, close }: { reload: Reload; close: () => void }) {
  const act = useAct(reload);
  const [typed, setTyped] = useState("");
  const [profile, setProfile] = useState("full");
  const [expiry, setExpiry] = useState("never");
  const [person, setPerson] = useState("");
  const [reach, setReach] = useState("");
  const people = useRead(readPeople).data ?? [];
  async function add(e: Event) {
    e.preventDefault();
    const name = shortName(typed);
    const display = typed.trim();
    const r = await act.run(async () => {
      if (!name) throw new Error("Use at least one letter or digit in the name.");
      const made = await call<{ name: string }>("clients.add", { name, profile, expiry, person, reach });
      if (display !== made.name) await call("clients.rename", { name: made.name, display_name: display });
      return made;
    }, () => "");
    if (!r) return;
    close();
    openQr({ name: r.name, display });
  }
  return (
    <form class="form" onSubmit={add}>
      <Said act={act} />
      <label class="field"><span>Name</span><input autoFocus required maxLength={40} placeholder="Anna's iPhone" autoComplete="off" value={typed} onInput={(e) => setTyped(e.currentTarget.value)} /></label>
      {!!people.length && (
        <label class="field">
          <span>Owner</span>
          <select value={person} onChange={(e) => (setPerson(e.currentTarget.value), reach === "own" && setReach(""))}>
            <option value="">Nobody, like for a guest</option>
            {people.filter((p) => p.on).map((p) => <option key={p.name} value={p.name}>{p.name}</option>)}
          </select>
        </label>
      )}
      <fieldset class="choices">
        <legend>What goes through the VPN?</legend>
        <label><input type="radio" name="profile" checked={profile === "full"} onChange={() => setProfile("full")} /><span><strong>Everything</strong><small>All its internet traffic. Needed to use an exit node.</small></span></label>
        <label><input type="radio" name="profile" checked={profile === "split"} onChange={() => setProfile("split")} /><span><strong>Only what is on the VPN</strong><small>It reaches your other devices. Its internet stays as it is.</small></span></label>
      </fieldset>
      <label class="field">
        <span>May reach</span>
        <select value={reach} onChange={(e) => setReach(e.currentTarget.value)}>
          <option value="">As set for everybody in Settings, Access</option>
          <option value="none">Only the internet and the exit nodes</option>
          {person && <option value="own">Only the devices of {person}</option>}
          <option value="all">Every device</option>
        </select>
        <small>You can change it at any time, also to single devices.</small>
      </label>
      <label class="field">
        <span>Access ends</span>
        <select value={expiry} onChange={(e) => setExpiry(e.currentTarget.value)}>
          <option value="never">Never</option><option value="1d">In a day</option><option value="7d">In a week</option><option value="30d">In 30 days</option>
        </select>
      </label>
      <div class="btn-row"><button class="btn" disabled={act.busy || !typed.trim()}>{act.busy ? "Adding…" : "Add device"}</button></div>
    </form>
  );
}
const openAdd = (reload: Reload) => void ask<void>("Add a device with the WireGuard app", (close) => <Add reload={reload} close={() => close()} />);
