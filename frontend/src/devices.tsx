// One row per device, and the windows that open from it: QR code, one-time link, details and removal.
import { Download, Laptop, Link as LinkIcon, Pencil, QrCode, Router, Server, Smartphone, Tablet, Trash2, Tv } from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import { CopyButton, Said, Switch, useAct } from "./act";
import { call, fetchRaw, read } from "./api";
import { openVpnSection, useHost } from "./bridge";
import { type Device, type Links, rate } from "./data";
import { failText } from "./crash";
import { ask } from "./modal";

type Reload = () => Promise<unknown>;
const ICONS: Record<string, typeof Laptop> = { phone: Smartphone, tablet: Tablet, laptop: Laptop, desktop: Laptop, server: Server, router: Router, tv: Tv };

/** The last 24 hours of traffic, drawn behind the row. */
function Traffic({ d }: { d: Device }) {
  if (!d.spark?.some((v) => v > 0)) return null;
  const step = 100 / (d.spark.length - 1);
  const line = d.spark.map((v, i) => `${(i * step).toFixed(2)},${(30 - v * 0.28).toFixed(2)}`).join(" L");
  return (
    <svg class="traffic" viewBox="0 0 100 30" preserveAspectRatio="none" aria-hidden="true">
      <path d={`M0,30 L${line} L100,30 Z`} />
    </svg>
  );
}

export function DeviceRow({ d, links, reload }: { d: Device; links: Links | null; reload: Reload }) {
  const act = useAct(reload);
  const Icon = ICONS[d.type] ?? (d.type === "other" ? Smartphone : Laptop);
  const node = links?.nodes.find((n) => n.name === d.name);
  const at = links?.exits[d.name] ?? "";
  const nodes = links?.nodes.filter((n) => n.exit) ?? [];
  const lost = nodes.find((n) => n.name === at)?.lost;
  const chooses = !!links?.devices.some((x) => x.name === d.name) && !node && (nodes.length > 0 || !!at);
  const dns = links?.dns[d.name];

  async function setExit(to: string) {
    const r = await act.run(
      () => call<{ new_config: boolean; by_itself: boolean }>("links.set_exit", { device: d.name, node: to }),
      (r) => !to
        ? "Goes out through this server now, which can see the sites it visits."
        : r.by_itself
          ? `The app on it connects straight to ${to} within a minute. Until then it has no internet.`
          : `Goes out through ${to} now, by way of this server, which can see the sites it visits. ${nodes.find((n) => n.name === to)?.provider === "pia" ? "The OpsDesk app on it would go there straight." : ""}`,
    );
    if (r?.new_config) openQr(d, "This device only sent VPN traffic until now. Load its new settings on it once: scan this code or use the file.");
  }

  return (
    <li class={`row${d.enabled ? "" : " off"}`}>
      <Traffic d={d} />
      <span class={`face ${d.state}`}><Icon size={20} aria-hidden="true" /><i /></span>
      <div class="who">
        <button type="button" class="name" title="Details" onClick={() => openDetails(d, reload)}>{d.display}<Pencil size={13} aria-hidden="true" /></button>
        <small>
          <span>{d.ip}</span>
          {d.this_device && <span class="tag">This device</span>}
          <span>{d.state_text}</span>
          {d.online && <span class="rates">↓ {rate(d.rate_down)} ↑ {rate(d.rate_up)}</span>}
          <span title="Used this month">{d.month_h}</span>
          {node?.exit && <span class="tag">Exit node</span>}
          {(d.expiry.state === "active" || d.expiry.state === "expired") && <span class="tag warn">{d.expiry.label || "Ended"}</span>}
        </small>
        {at && dns?.direct && <small>Goes straight to {at}, not through this server.</small>}
        {at && !!lost && !dns?.direct && <small class="warn">{at} is not answering{links?.home.includes(d.name) ? ", so it goes out through this server meanwhile" : ", so it has no internet"}.</small>}
        {at && !lost && dns && !dns.ok && <small class="warn">{dns.text}.</small>}
        {act.error && <small class="error" role="alert">{act.error}</small>}
        {act.note && <small class="ok" role="status">{act.note}</small>}
      </div>
      {chooses && (
        <label class="exit">
          <span>Exit node</span>
          <select value={at} disabled={act.busy} aria-label={`Exit node of ${d.display}`} onChange={(e) => void setExit(e.currentTarget.value)}>
            <option value="">This server</option>
            {at && !nodes.some((n) => n.name === at) && <option value={at}>{at} (gone)</option>}
            {nodes.map((n) => <option key={n.name} value={n.name}>{n.name}{n.lost && n.name !== at ? " (not answering)" : ""}</option>)}
          </select>
        </label>
      )}
      <div class="acts">
        <Switch
          on={d.enabled}
          label={d.enabled ? `Turn off ${d.display}` : `Turn on ${d.display}`}
          busy={act.busy}
          onChange={(on) => void (on && d.expiry.state === "expired"
            ? openDetails(d, reload)
            : on
              ? act.run(() => call("clients.enable", { name: d.name }), () => "On.")
              : openTurnOff(d, reload))}
        />
        <button type="button" class="icon" title="QR code" aria-label={`QR code of ${d.display}`} onClick={() => openQr(d)}><QrCode size={17} aria-hidden="true" /></button>
        <button type="button" class="icon" title="One-time link" aria-label={`One-time link for ${d.display}`} onClick={() => openLink(d)}><LinkIcon size={17} aria-hidden="true" /></button>
        <button type="button" class="icon danger" title="Remove" aria-label={`Remove ${d.display}`} onClick={() => openRemove(d, reload)}><Trash2 size={17} aria-hidden="true" /></button>
      </div>
    </li>
  );
}

const fileOf = (name: string) => `/api/v1/files/clients/${encodeURIComponent(name)}`;
type Named = { name: string; display: string };

function Qr({ d, why }: { d: Named; why?: string }) {
  const [svg, setSvg] = useState("");
  const [error, setError] = useState("");
  useEffect(() => {
    fetchRaw(`${fileOf(d.name)}/qr.svg`, {}, (r) => r.text()).then(setSvg, (e) => setError(failText(e)));
  }, [d.name]);
  if (error) return <p class="error" role="alert">{error}</p>;
  return (
    <div class="flow center">
      <p class="muted">{why ?? "An Android phone or Windows PC is better off with the OpsDesk app: it can go straight to an exit node, so this server never sees its traffic. For anything else, install the WireGuard app, tap +, and scan this code or open the file."}</p>
      {svg ? <img class="qr" src={`data:image/svg+xml,${encodeURIComponent(svg)}`} alt={`QR code of ${d.display}`} /> : <div class="qr wait" role="status" aria-label="Loading" />}
      <a class="btn" href={`${fileOf(d.name)}/config`} download={`${d.name}.conf`}><Download size={16} aria-hidden="true" />Download the file</a>
      <p class="muted">Whoever has this code or file can use your VPN as this device.</p>
    </div>
  );
}
export const openQr = (d: Named, why?: string) => void ask<void>(d.display, () => <Qr d={d} why={why} />);

function OneTimeLink({ d }: { d: Named }) {
  const act = useAct();
  const [url, setUrl] = useState("");
  const [ttl, setTtl] = useState("24h");
  async function make(e: Event) {
    e.preventDefault();
    const r = await act.run(() => call<{ token: string }>("invites.create", { name: d.name, ttl }), () => "");
    if (r) setUrl(`${location.origin}/i/${r.token}`);
  }
  if (url)
    return (
      <div class="flow">
        <p class="muted">Open this on the device, or send it to whoever uses it. It works once, and the page shows their QR code and file.</p>
        <p class="mono">{url}</p>
        <div class="btn-row"><CopyButton text={url} label="Copy the link" primary /></div>
      </div>
    );
  return (
    <form class="form" onSubmit={make}>
      <p class="muted">A link that sets up {d.display} once. A link you made before for it stops working.</p>
      <Said act={act} />
      <label class="field">
        <span>Works for</span>
        <select value={ttl} onChange={(e) => setTtl(e.currentTarget.value)}>
          <option value="1h">1 hour</option>
          <option value="24h">24 hours</option>
          <option value="7d">7 days</option>
        </select>
      </label>
      <div class="btn-row"><button class="btn" disabled={act.busy}>Make the link</button></div>
    </form>
  );
}
const openLink = (d: Named) => void ask<void>(`Link for ${d.display}`, () => <OneTimeLink d={d} />);

/** Off here means the server refuses the device, which is not the same as disconnecting it. */
function TurnOff({ d, reload, close }: { d: Device; reload: Reload; close: () => void }) {
  const act = useAct(reload);
  const host = useHost();
  if (d.this_device)
    return (
      <div class="flow">
        <p>You are using {d.display} right now. Turned off here, it would lose the VPN and could not turn itself on again.</p>
        <p>{host.vpn ? "To stop using the VPN, disconnect on its own VPN page." : "To stop using the VPN, disconnect in the app on this device."}</p>
        <div class="btn-row">
          {host.vpn && <button type="button" class="btn" onClick={() => (close(), openVpnSection())}>Open the VPN page</button>}
          <button type="button" class="btn secondary" onClick={close}>Cancel</button>
        </div>
      </div>
    );
  return (
    <div class="flow">
      <p>The server refuses this device until you turn it on again here. If all its internet goes through the VPN, it has none until someone disconnects on the device itself.</p>
      <Said act={act} />
      <div class="btn-row">
        <button type="button" class="btn danger" disabled={act.busy} onClick={async () => (await act.run(() => call("clients.disable", { name: d.name }), () => "")) && close()}>{act.busy ? "Turning off…" : "Turn off"}</button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={close}>Cancel</button>
      </div>
    </div>
  );
}
const openTurnOff = (d: Device, reload: Reload) => void ask<void>(d.this_device ? "This is the device you are using" : `Turn off ${d.display}?`, (close) => <TurnOff d={d} reload={reload} close={() => close()} />);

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
const openRemove = (d: Named & { this_device?: boolean }, reload: Reload) => void ask<void>(`Remove ${d.display}?`, (close) => <Remove d={d} reload={reload} close={() => close()} />);

function Details({ d, reload, close }: { d: Device; reload: Reload; close: () => void }) {
  const act = useAct(reload);
  const [name, setName] = useState(d.display);
  const [ends, setEnds] = useState(d.expiry.state === "active" ? "keep" : "never");
  const [date, setDate] = useState("");
  const [lan, setLan] = useState<{ lan_access: boolean | null; lan_global: boolean } | null>(null);
  useEffect(() => {
    read<{ lan_access: boolean | null; lan_global: boolean }>("clients.sheet_live", { name: d.name }).then(setLan, () => {}); // only one line of this window
  }, []);
  async function save(e: Event) {
    e.preventDefault();
    const r = await act.run(async () => {
      if (name.trim() !== d.display) await call("clients.rename", { name: d.name, display_name: name.trim() === d.name ? "" : name.trim() });
      if (ends === "keep") return true;
      const end = ends === "at" ? { expiry: "at", at: `${date}T23:59` } : { expiry: ends };
      if (d.expiry.state === "expired") await call("clients.enable", { name: d.name, ...end }); // turning it on asks for a new end
      else if (ends !== "never" || d.expiry.state === "active") await call("clients.set_expiry", { name: d.name, ...end });
      return true;
    });
    if (r) close();
  }
  return (
    <form class="form" onSubmit={save}>
      <Said act={act} />
      <label class="field"><span>Name</span><input value={name} maxLength={40} required onInput={(e) => setName(e.currentTarget.value)} /></label>
      <label class="field">
        <span>Access ends</span>
        <select value={ends} onChange={(e) => setEnds(e.currentTarget.value)}>
          {d.expiry.state === "active" && <option value="keep">{d.expiry.label}</option>}
          <option value="never">Never</option>
          <option value="1d">In a day</option>
          <option value="7d">In a week</option>
          <option value="30d">In 30 days</option>
          <option value="at">On a date…</option>
        </select>
      </label>
      {ends === "at" && <label class="field"><span>Last day</span><input type="date" required value={date} onInput={(e) => setDate(e.currentTarget.value)} /></label>}
      {lan?.lan_global && lan.lan_access !== null && (
        <div class="line">
          <span>May reach your home network</span>
          <Switch on={!!lan.lan_access} label="May reach your home network" busy={act.busy} onChange={async (enabled) => {
            const r = await act.run(() => call<{ lan_access: boolean }>("clients.set_lan_access", { name: d.name, enabled }), () => "Saved. Load the device's new settings on it once.");
            if (r) setLan({ ...lan, lan_access: r.lan_access });
          }} />
        </div>
      )}
      <p class="muted">{d.ip} · today {d.today_h} · this month {d.month_h}</p>
      <div class="btn-row">
        <button class="btn" disabled={act.busy || !name.trim()}>{act.busy ? "Saving…" : "Save"}</button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={() => (close(), openPcCode(d))}>Connect with the Windows app</button>
      </div>
    </form>
  );
}
const openDetails = (d: Device, reload: Reload) => void ask<void>(d.display, (close) => <Details d={d} reload={reload} close={() => close()} />);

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
  if (!totp) return <p>Turn on two-factor sign-in under Settings first.</p>;
  if (made)
    return (
      <div class="flow">
        <p class="muted">Type these in the app on the PC. The code works once, for 15 minutes.</p>
        <p>Server address</p><p class="mono">{made.address}</p>
        <p>One-time code</p><p class="mono">{made.pc_code}</p>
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

/** The server's own short name for a device: up to 15 letters, digits, dots and dashes. */
export const shortName = (typed: string) =>
  typed.normalize("NFKD").replace(/\p{M}/gu, "").replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^[^A-Za-z0-9]+|-+$/g, "").slice(0, 15).replace(/-+$/, "");

function Add({ reload, close }: { reload: Reload; close: () => void }) {
  const act = useAct(reload);
  const [typed, setTyped] = useState("");
  const [profile, setProfile] = useState("full");
  const [expiry, setExpiry] = useState("never");
  async function add(e: Event) {
    e.preventDefault();
    const name = shortName(typed);
    const display = typed.trim();
    const r = await act.run(async () => {
      if (!name) throw new Error("Use at least one letter or digit in the name.");
      const made = await call<{ name: string }>("clients.add", { name, profile, expiry });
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
      <label class="field"><span>Name</span><input autoFocus required maxLength={40} placeholder="My phone" autoComplete="off" value={typed} onInput={(e) => setTyped(e.currentTarget.value)} /></label>
      <fieldset class="choices">
        <legend>What goes through the VPN?</legend>
        <label><input type="radio" name="profile" checked={profile === "full"} onChange={() => setProfile("full")} /><span><strong>Everything</strong><small>All its internet traffic. Needed to use an exit node.</small></span></label>
        <label><input type="radio" name="profile" checked={profile === "split"} onChange={() => setProfile("split")} /><span><strong>Only the VPN</strong><small>Reaches your other devices; its internet stays as it is.</small></span></label>
      </fieldset>
      <label class="field">
        <span>Access ends</span>
        <select value={expiry} onChange={(e) => setExpiry(e.currentTarget.value)}>
          <option value="never">Never</option><option value="1d">In a day</option><option value="7d">In a week</option><option value="30d">In 30 days</option>
        </select>
      </label>
      <div class="btn-row"><button class="btn" disabled={act.busy || !typed.trim()}>{act.busy ? "Adding…" : "Add"}</button></div>
    </form>
  );
}
export const openAdd = (reload: Reload) => void ask<void>("Add a device", (close) => <Add reload={reload} close={() => close()} />);
