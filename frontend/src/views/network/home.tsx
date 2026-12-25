// The home map: everything on the home network and the VPN in one picture, with what connects it. Tap a thing
// to name it, say it is yours, or wake it. Looked at every two minutes; this page asks again on its own.
import { Gamepad2, Globe, HardDrive, Laptop, Lightbulb, Lock, Monitor, MonitorSmartphone, Printer, Router, Server, Smartphone, Speaker, Tablet, Tv, Video } from "lucide-preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { read } from "../../api";
import { ago, rate } from "../../format";
import { Bar } from "../../progress";
import { type Floor, Scene, type Thing } from "../../scene";
import { onStream, useDevices, useRates, useTick } from "../../store";
import type { BgJob, Device, State } from "../../types";
import { Skeleton } from "../../ui";
import { St } from "../dash/bits";
import { Drawer } from "../dash/drawer";
import { tower } from "../dash/servers";
import { usePartAction } from "../settings/common";
import { navigate } from "../../router";
import { Confirm, errMessage, op, Status } from "./common";
import { PageHead } from "../../page-head";
import { useDevicesHead } from "../devices-tabs";

type Node = {
  id: string; name: string; named: boolean; label: string; own_name: string; type: string; role: string; guest_of: string; ip: string; mac: string; vendor: string;
  private: boolean; known: boolean; online: boolean; first_seen: number; last_seen: number; device: string; vpn: "" | "on" | "off"; can_wake: boolean;
};
type Net = { id: string; cidr: string; gateway: string; enabled: boolean; own: boolean; via: string[]; looker: string; looked: number; error: string; learning_until: number; nodes: Node[] };
type Away = { id: string; name: string; type: string; server: boolean; here: boolean; state: State; online: boolean; last_seen: number; address: string };
type HomeMap = { nets: Net[]; away: Away[]; looking: boolean };

const ICONS: Record<string, typeof Server> = {
  phone: Smartphone, tablet: Tablet, laptop: Laptop, desktop: Monitor, server: Server, router: Router, tv: Tv, printer: Printer, camera: Video, speaker: Speaker, console: Gamepad2, smart: Lightbulb,
};
const KINDS: [string, string][] = [
  ["phone", "Phone"], ["tablet", "Tablet"], ["laptop", "Laptop"], ["desktop", "Desktop"], ["server", "Server"], ["router", "Router or access point"], ["tv", "TV"], ["printer", "Printer"],
  ["camera", "Camera"], ["speaker", "Speaker"], ["console", "Game console"], ["smart", "Smart home"], ["other", "Something else"],
];
// Things without a network card worth waking: a "Wake" button there would only ever fail.
const NO_WAKE = ["phone", "tablet", "smart", "speaker", "camera", "router", "printer"];
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const clock = (t: number) => {
  const near = Math.abs(Date.now() / 1000 - t) < 6 * 86400;
  return new Date(t * 1000).toLocaleString([], near ? { weekday: "short", hour: "2-digit", minute: "2-digit" } : { day: "numeric", month: "short", year: "numeric" });
};

function Tile(props: { icon: typeof Server; name: string; sub: string; on: boolean; fresh?: boolean; vpn?: boolean; dim?: boolean; href?: string; onClick?: () => void }) {
  const Icon = props.icon;
  const inside = (
    <>
      <Icon size={20} strokeWidth={1.75} aria-hidden="true" />
      <span class="two"><strong>{props.name}</strong><small>{props.sub}</small></span>
      {props.vpn && <Lock size={14} aria-label="On the VPN" />}
      <span class={`hm-dot${props.on ? " on" : ""}`} role="img" aria-label={props.on ? "Online" : "Offline"} />
    </>
  );
  const cls = `hm-t${props.on ? " on" : ""}${props.fresh ? " fresh" : ""}`;
  return <li class={cls}>{props.href ? <a href={props.href}>{inside}</a> : <button type="button" onClick={props.onClick}>{inside}</button>}</li>;
}

function Details({ n, net, job, reload, close }: { n: Node; net: Net; job: BgJob | undefined; reload: () => Promise<void>; close: () => void }) {
  const act = usePartAction(reload, false);
  const [label, setLabel] = useState(n.label || (n.known && n.named ? n.name : n.own_name));
  const [type, setType] = useState(n.type);
  const waking = job?.state === "running";
  const save = async () => {
    if (await act.run(() => op("home.save_device", { id: n.id, label: label.trim() === n.own_name && !n.label ? "" : label.trim(), type }), () => "Saved.")) close();
  };
  const facts: [string, string][] = [
    ["Address", n.ip],
    ["Made by", n.vendor || (n.private ? "Hidden: it uses a private address" : "Unknown")],
    ["Hardware address", n.mac],
    ...(n.guest_of ? [["Virtual machine on", n.guest_of] as [string, string]] : []),
    ...(n.vpn ? [["VPN", n.vpn === "on" ? "Connected" : "Not connected"] as [string, string]] : []),
    ...(n.first_seen ? [["First seen", clock(n.first_seen)], ["Last seen", ago(n.last_seen)]] as [string, string][] : []),
  ];
  return (
    <>
      {!n.known && (
        <div class="hm-new flow">
          <p>It joined {ago(n.first_seen)} and was not here before.</p>
          <p class="s">Not yours? Block it and change the Wi-Fi password on <a href={`http://${net.gateway}`} target="_blank" rel="noreferrer">your router</a>.</p>
        </div>
      )}
      <div class="hm-form flow">
        <label>Name<input type="text" maxLength={40} value={label} placeholder="Kitchen tablet" onInput={(e) => setLabel(e.currentTarget.value)} /></label>
        <label>What it is<select value={type} onChange={(e) => setType(e.currentTarget.value)}>{KINDS.map(([k, w]) => <option key={k} value={k}>{w}</option>)}</select></label>
        <div class="btn-row">
          <button type="button" class="btn" disabled={act.busy} onClick={() => void save()}>{n.known ? "Save" : "It's mine"}</button>
          {n.device && <a class="btn secondary" href={`/app/devices/${encodeURIComponent(n.device)}`}>Open its page</a>}
          {!n.online && n.can_wake && !NO_WAKE.includes(n.type) && <button type="button" class="btn secondary" disabled={waking || act.busy} onClick={() => void act.run(() => op("home.wake", { id: n.id }), () => "")}>Wake</button>}
          {!n.online && !n.role && (
            <Confirm
              label="Forget"
              title="Forget this device?"
              confirmLabel="Forget"
              secondary
              busy={act.busy}
              onConfirm={async () => {
                const done = await act.run(() => op("home.forget_device", { id: n.id }), () => "Forgotten.");
                if (!done) return false;
                close();
              }}
            >
              If it comes back it shows as a new device.
            </Confirm>
          )}
        </div>
        {act.error && <p class="error" role="alert">{act.error}</p>}
        {job && waking && <div role="status"><p class="s">{job.detail || "Sending the signal"}</p><Bar share={null} label="Waking" /></div>}
        {job && !waking && <p class={job.state === "done" ? "ok-note" : "error"} role="status">{job.detail}</p>}
      </div>
      <div class="hm-facts">{facts.map(([k, v]) => <div class="fact" key={k}><span>{k}</span><span class="num">{v}</span></div>)}</div>
    </>
  );
}

/** The same map as a picture: each network a floor, managed servers as towers, the rest as small blocks. */
function picture(d: HomeMap, devices: Device[]): Floor[] {
  const server = (id: string) => devices.find((x) => x.id === id && (x.host_id || x.this_server));
  const floors: Floor[] = d.nets.filter((n) => n.nodes.length).map((net) => ({
    key: net.id, label: net.own ? "At home" : `Behind ${net.via.join(" and ")}`,
    things: net.nodes.map((n): Thing => {
      const s = server(n.device);
      const t = s && tower(s);
      return { ...t, tower: !!t, id: n.id, name: n.name, on: n.online, tone: t ? t.tone : n.online ? "ok" : "idle", type: n.type, fresh: !n.known };
    }),
  }));
  const away = d.away.map((a): Thing => {
    const s = a.server ? server(a.id) : undefined;
    const t = s && tower(s);
    return { ...t, tower: !!t, id: `away:${a.id}`, name: a.name, on: a.online, tone: a.state.tone, type: a.type };
  });
  return [...floors, { key: "away", label: floors.length ? "Elsewhere" : "On your VPN", things: away }];
}

function NetBranch({ net, pick, act }: { net: Net; pick: (id: string) => void; act: ReturnType<typeof usePartAction> }) {
  const router = net.nodes.find((n) => n.role === "router");
  const rest = net.nodes.filter((n) => n !== router);
  const on = net.nodes.filter((n) => n.online).length;
  const set = (enabled: boolean) => void act.run(() => op<{ message: string }>("home.set_net", { id: net.id, enabled }), (r) => r.message);
  return (
    <section class="hm-b" aria-label={`Network ${net.cidr}`}>
      <div class="hm-h">
        <Router size={22} strokeWidth={1.75} aria-hidden="true" />
        <div class="two">
          <h2>{net.own ? "At home" : `Behind ${net.via.join(" and ")}`}</h2>
          <small>{net.cidr}{net.enabled && `, ${on} of ${net.nodes.length} online`}</small>
        </div>
        {router && <button type="button" class="bt" onClick={() => pick(router.id)}>Router</button>}
        {!net.enabled ? <button type="button" class="bt" disabled={act.busy} onClick={() => set(true)}>Look here too</button> : !net.own && <button type="button" class="bt" disabled={act.busy} onClick={() => set(false)}>Stop looking</button>}
      </div>
      {net.error && <p class="hm-say warn-line">Can't look now: {net.error}.</p>}
      {net.enabled && net.learning_until > 0 && <p class="hm-say s">Learning what is yours until {clock(net.learning_until)}. After that, you hear about anything new.</p>}
      {!net.enabled && <p class="hm-say s">Only your servers here are known. OpsDesk can look for the rest through {net.via[0]}.</p>}
      <ul class="hm-k">
        {rest.map((n) => (
          <Tile key={n.id} icon={n.role === "opsdesk" ? HardDrive : ICONS[n.type] ?? MonitorSmartphone} name={n.name} on={n.online} fresh={!n.known} vpn={n.vpn === "on"}
            sub={!n.known ? `New, ${ago(n.first_seen)}` : n.online || !n.last_seen ? n.ip : `Seen ${ago(n.last_seen)}`} onClick={() => pick(n.id)} />
        ))}
      </ul>
    </section>
  );
}

export function HomeView() {
  const [d, setD] = useState<HomeMap | null>(null);
  const [error, setError] = useState("");
  const [open, setOpen] = useState("");
  const [jobs, setJobs] = useState<Record<string, BgJob>>({});
  const live = useRef(true);
  const rates = useRates();
  const { devices } = useDevices();
  useTick(30);
  const load = async () => {
    try {
      const r = await read<HomeMap>("home.map");
      if (live.current) (setD(r), setError(""));
    } catch (e) {
      if (live.current) setError(errMessage(e));
    }
  };
  const act = usePartAction(load, false);
  useEffect(() => {
    live.current = true;
    void load();
    const every = setInterval(() => document.visibilityState === "visible" && void load(), 20000);
    const off = onStream("job", (raw) => {
      const j = raw as BgJob;
      if (j.kind !== "home-look" && !j.kind?.startsWith("wake:")) return;
      setJobs((all) => ({ ...all, [j.kind]: j }));
      if (j.state !== "running") void load();
    });
    return () => {
      live.current = false;
      clearInterval(every);
      off();
    };
  }, []);
  const look = () => act.run(() => op("home.look"), () => "");
  const looking = jobs["home-look"] ? jobs["home-look"].state === "running" : !!d?.looking;
  const nets = d?.nets ?? [];
  const at = nets.flatMap((net) => net.nodes.map((n) => ({ n, net }))).find((x) => x.n.id === open);
  const fresh = nets.flatMap((x) => x.nodes).filter((n) => !n.known).length;
  const looked = Math.max(0, ...nets.map((n) => n.looked));
  const [servers, others] = [d?.away.filter((a) => a.server) ?? [], d?.away.filter((a) => !a.server) ?? []];
  const branch = (title: string, sub: string, rows: Away[]) => rows.length > 0 && (
    <section class="hm-b vpn" aria-label={title}>
      <div class="hm-h"><Lock size={20} strokeWidth={1.75} aria-hidden="true" /><div class="two"><h2>{title}</h2><small>{sub}</small></div></div>
      <ul class="hm-k">
        {rows.map((a, i) => <Tile key={a.id + i} icon={a.here ? HardDrive : ICONS[a.type] ?? MonitorSmartphone} name={a.name} on={a.online} sub={a.online || !a.last_seen ? a.address || a.state.label : `Seen ${ago(a.last_seen)}`} href={`/app/devices/${encodeURIComponent(a.id)}`} />)}
      </ul>
    </section>
  );
  return (
    <div class="board">
      <PageHead {...useDevicesHead("map")} actions={nets.some((n) => n.enabled) && <button type="button" class="bt end" disabled={looking || act.busy} onClick={() => void look()}>{looking ? "Looking…" : "Look now"}</button>} />
      {(fresh > 0 || looked > 0) && <p class="sub">{fresh > 0 && <><St tone="warn">{`${fresh} new`}</St>{" "}</>}{looked > 0 && `Looked ${ago(looked)}`}</p>}
      {error && <p class="error" role="alert">{error}</p>}
      <Status error={act.error} note={act.note} />
      {!d && !error && <Skeleton rows={6} label="Drawing the map" />}
      {d && (nets.some((n) => n.nodes.length) || d.away.length > 0) && (
        <section class="pn" aria-label="Picture">
          <div class="pn-h"><h2>Everything you have</h2><span class="s">Servers are towers, taller is busier</span></div>
          <Scene floors={picture(d, devices)} listed label="Your home network and the VPN" onPick={(id) => (id.startsWith("away:") ? navigate(`/devices/${encodeURIComponent(id.slice(5))}`) : setOpen(id))} />
        </section>
      )}
      {d && (
        <section class="pn hm" aria-label="Map">
          {looking && <Bar share={null} label="Looking at your home network" />}
          <div class="hm-h hm-root"><Globe size={22} strokeWidth={1.75} aria-hidden="true" /><div class="two"><h2>Internet</h2><small>{rates ? `VPN traffic now: ${rate(rates.down)} down, ${rate(rates.up)} up` : "Your network and the VPN meet here"}</small></div></div>
          {nets.map((net) => <NetBranch key={net.id} net={net} pick={setOpen} act={act} />)}
          {!nets.length && !looking && (
            <section class="hm-b">
              <div class="hm-h"><Router size={22} strokeWidth={1.75} aria-hidden="true" /><div class="two"><h2>No home network found yet</h2><small>OpsDesk looks from servers that are on one. A rented server has none.</small></div><button type="button" class="bt" disabled={act.busy} onClick={() => void look()}>Look now</button></div>
            </section>
          )}
          {branch("Servers elsewhere", "Connected through the VPN", servers)}
          {branch("Away from home", `${plural(others.filter((o) => o.online).length, "device")} on the VPN now`, others)}
        </section>
      )}
      <Drawer open={!!at} title={at?.n.name ?? ""} sub={at ? (at.n.online ? "Online now" : at.n.last_seen ? `Last seen ${ago(at.n.last_seen)}` : "Offline") : ""} onClose={() => setOpen("")}>
        {at && <Details key={at.n.id} n={at.n} net={at.net} job={jobs[`wake:${at.n.id}`]} reload={load} close={() => setOpen("")} />}
      </Drawer>
    </div>
  );
}
