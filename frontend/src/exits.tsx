// Exit nodes: where a device's internet traffic can leave instead of this server. Private Internet Access
// with your own account, or the WireGuard file of any other provider or server.
import { Globe, Info, Plus, Server, X } from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import { Said, useAct } from "./act";
import { call, read } from "./api";
import { failText } from "./crash";
import type { Device, Exit, Links } from "./data";
import { Menu } from "./menu";
import { ask } from "./modal";

type Reload = () => Promise<unknown>;
const kind = (n: Exit) => (n.provider === "pia" ? `Private Internet Access · ${n.place}` : n.provider ? n.place || "WireGuard file" : "Your own server");
export const exitNodes = (links: Links) => links.nodes.filter((n) => n.exit || n.provider);
const used = (n: number) => `${n} ${n === 1 ? "device" : "devices"}`;

/** The devices whose internet goes out through node, "" for this server, and those that could. */
function ways(links: Links, devices: Device[], node: string) {
  const may = devices.filter((d) => links.devices.some((x) => x.name === d.name && x.full) && !links.nodes.some((n) => n.exit && n.name === d.name));
  return { here: may.filter((d) => (links.exits[d.name] ?? "") === node), away: may.filter((d) => (links.exits[d.name] ?? "") !== node) };
}

export function Exits({ links, devices, host, reload }: { links: Links | null; devices: Device[]; host: string; reload: Reload }) {
  const nodes = links ? exitNodes(links) : [];
  const add = () => void ask<void>("Add an exit node", (close) => <Add reload={reload} close={() => close()} />);
  const foot = (node: string, name: string) => {
    if (!links) return null;
    const { here, away } = ways(links, devices, node);
    return (
      <footer>
        <span class={here.length ? "chip good" : "chip"} title={here.map((d) => d.display).join(", ")}>{used(here.length)}</span>
        {away.length ? <button type="button" class="btn secondary" onClick={() => openAll(node, name, away, reload)}>Route all here</button> : !!here.length && <small>Active for all</small>}
      </footer>
    );
  };
  return (
    <section aria-labelledby="exits">
      <header class="sub-head">
        <h2 id="exits">Exit Nodes</h2>
        {links && <span class="chip">{nodes.length + 1}</span>}
        <button type="button" class="btn secondary" onClick={add}><Plus size={16} aria-hidden="true" />Add</button>
      </header>
      <ul class="exits">
        <li class="card">
          <div class="exit-top">
            <span class="face online"><Server size={18} aria-hidden="true" /><i /></span>
            <div class="who">
              <span class="name"><strong>This server</strong><span class="chip">Built-in</span><span class="chip good">Default</span></span>
              <small>Straight to the internet{host && ` · ${host}`}</small>
              <small class="ok">Connected</small>
            </div>
          </div>
          {foot("", "this server")}
        </li>
        {nodes.map((n) => (
          <li class="card" key={n.name}>
            <div class="exit-top">
              <span class={`face ${n.lost ? "lost" : "online"}`}><Globe size={18} aria-hidden="true" /><i /></span>
              <div class="who">
                <span class="name"><strong>{n.name}</strong></span>
                <small>{kind(n)}</small>
                <small class={n.lost ? "error" : "ok"}>{n.lost ? "Not answering" : "Connected"}</small>
                {n.problem && <small class="warn">{n.problem}</small>}
              </div>
              <Menu label={`More for ${n.name}`} items={[{ text: "Remove", danger: true, run: () => void ask<void>(`Remove ${n.name}?`, (close) => <Remove n={{ ...n, devices: n.devices.map((d) => devices.find((x) => x.name === d)?.display ?? d) }} reload={reload} close={() => close()} />) }]} />
            </div>
            {n.exit && foot(n.name, n.name)}
          </li>
        ))}
      </ul>
      <p class="muted">{nodes.length
        ? "Exit nodes decide where a device's internet goes out. People can also choose one in the OpsDesk app."
        : "Now this server, and the company you rent it from, can see which sites your devices visit. Add Private Internet Access or another VPN to change that, then route your devices there."}</p>
    </section>
  );
}

const HIDDEN = "opsdesk-unused";

/** An exit node was added, and no device goes out through any: the step that is easily forgotten. */
export function Unused({ links, devices, reload }: { links: Links; devices: Device[]; reload: Reload }) {
  const [hidden, setHidden] = useState(() => { try { return localStorage.getItem(HIDDEN) ?? ""; } catch { return ""; } });
  const n = exitNodes(links).find((x) => x.exit && !x.lost && !x.devices.length && !hidden.split(" ").includes(x.name));
  const away = n && ways(links, devices, n.name).away;
  if (!n || !away?.length || Object.values(links.exits).some(Boolean)) return null;
  const hide = () => {
    const now = `${hidden} ${n.name}`.trim();
    setHidden(now);
    try { localStorage.setItem(HIDDEN, now); } catch { /* then it is back after a reload */ }
  };
  return (
    <div class="info" role="status">
      <Info size={18} aria-hidden="true" />
      <p><strong>{n.name}</strong> is connected, but no device uses it yet. Choose it at a device, or for all of them here.</p>
      <button type="button" class="btn secondary" onClick={() => openAll(n.name, n.name, away, reload)}>Route all here</button>
      <button type="button" class="icon" aria-label="Hide this" onClick={hide}><X size={16} aria-hidden="true" /></button>
    </div>
  );
}

const openAll = (node: string, name: string, away: Device[], reload: Reload) =>
  void ask<void>(`Route all through ${name}?`, (close) => <RouteAll node={node} away={away} reload={reload} close={() => close()} />);

function RouteAll({ node, away, reload, close }: { node: string; away: Device[]; reload: Reload; close: () => void }) {
  const act = useAct(reload);
  const [again, setAgain] = useState<string[] | null>(null);
  if (again) return <div class="flow"><p>Done. Load the new settings once on {again.join(", ")}: press <b>Setup</b> at that device.</p><div class="btn-row"><button type="button" class="btn" onClick={close}>OK</button></div></div>;
  return (
    <div class="flow">
      <p>This changes {away.map((d) => d.display).join(", ")}.</p>
      <p>{node
        ? "A device with the OpsDesk app goes there straight, when it is Private Internet Access, and has no internet for up to a minute. Any other device goes by way of this server, which can still see the sites it visits."
        : "This server, and the company you rent it from, can then see the sites they visit."}</p>
      <Said act={act} />
      <div class="btn-row">
        <button type="button" class="btn" disabled={act.busy} onClick={async () => {
          const left = await act.run(async () => {
            const fresh: string[] = [];
            for (const d of away) if ((await call<{ new_config: boolean }>("links.set_exit", { device: d.name, node })).new_config) fresh.push(d.display);
            return fresh;
          }, () => "");
          if (left?.length) setAgain(left);
          else if (left) close();
        }}>{act.busy ? "Changing…" : "Route all"}</button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={close}>Cancel</button>
      </div>
    </div>
  );
}

function Remove({ n, reload, close }: { n: Exit; reload: Reload; close: () => void }) {
  const act = useAct(reload);
  return (
    <div class="flow">
      <p>{n.devices.length ? `Used by ${n.devices.join(", ")}. A device with the OpsDesk app has no internet until you choose another way out on it. Any other device goes out through this server from now on, which can then see the sites it visits.` : "No device uses it now."}</p>
      <Said act={act} />
      <div class="btn-row">
        <button type="button" class="btn danger" disabled={act.busy} onClick={async () => (await act.run(() => call("links.provider_remove", { name: n.name }), () => "")) && close()}>{act.busy ? "Removing…" : "Remove"}</button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={close}>Cancel</button>
      </div>
    </div>
  );
}

type Places = { places: { id: string; name: string }[]; account: boolean };

function Add({ reload, close }: { reload: Reload; close: () => void }) {
  const act = useAct(reload);
  const [from, setFrom] = useState<"pia" | "file">("pia");
  const [d, setD] = useState<Places | null>(null);
  const [error, setError] = useState("");
  const [other, setOther] = useState(false); // another account than the saved one
  const [v, setV] = useState({ username: "", password: "", place: "", name: "", file: "" });
  const load = () => {
    setError("");
    read<Places>("links.provider_places").then(setD, (e) => setError(failText(e)));
  };
  useEffect(load, []);
  const set = (key: keyof typeof v) => (e: { currentTarget: { value: string } }) => setV({ ...v, [key]: e.currentTarget.value });
  const saved = !!d?.account && !other;
  const input = from === "pia" ? { kind: from, place: v.place, ...(saved ? {} : { username: v.username, password: v.password }) } : { kind: from, name: v.name, file: v.file };
  const ready = from === "pia" ? !!v.place && (saved || (!!v.username && !!v.password)) : !!v.name && !!v.file;
  return (
    <form class="form" autocomplete="off" onSubmit={async (e) => {
      e.preventDefault();
      if (await act.run(() => call("links.provider_add", input), () => "")) close();
    }}>
      <Said act={act} />
      <fieldset class="choices">
        <legend>Where from?</legend>
        <label><input type="radio" name="from" checked={from === "pia"} onChange={() => setFrom("pia")} /><span><strong>Private Internet Access</strong><small>With your own account.</small></span></label>
        <label><input type="radio" name="from" checked={from === "file"} onChange={() => setFrom("file")} /><span><strong>A WireGuard file</strong><small>From another provider, or a server of your own.</small></span></label>
      </fieldset>
      {from === "pia" ? (
        <>
          {saved ? (
            <p class="muted">Your saved account is used. <button type="button" class="link" onClick={() => setOther(true)}>Use another one</button></p>
          ) : (
            <>
              <label class="field"><span>PIA username</span><input value={v.username} placeholder="p1234567" autocomplete="off" autocapitalize="none" spellcheck={false} onInput={set("username")} /></label>
              <label class="field"><span>PIA password</span><input type="password" value={v.password} autocomplete="new-password" onInput={set("password")} /></label>
              <p class="muted">Saved encrypted on your server and only sent to Private Internet Access.</p>
            </>
          )}
          <label class="field">
            <span>Place</span>
            <select value={v.place} disabled={!d} onChange={set("place")}>
              <option value="">{d ? "Choose a place" : error ? "Not available" : "Loading places…"}</option>
              {d?.places.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
          </label>
          {error && <p class="error" role="alert">{error} <button type="button" class="link" onClick={load}>Try again</button></p>}
        </>
      ) : (
        <>
          <label class="field">
            <span>WireGuard file</span>
            <input type="file" accept=".conf,text/plain" onChange={async (e) => {
              const f = e.currentTarget.files?.[0];
              if (f) setV({ ...v, name: v.name || f.name.replace(/\.[^.]*$/, "").replace(/[^A-Za-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 32), file: (await f.text()).slice(0, 9000) });
            }} />
          </label>
          <label class="field"><span>Name</span><input value={v.name} maxLength={32} placeholder="Mullvad-Sweden" autocomplete="off" onInput={set("name")} /></label>
          <p class="muted">Use a file made for this server only, not one a device already uses.</p>
        </>
      )}
      <div class="btn-row"><button class="btn" disabled={act.busy || !ready}>{act.busy ? "Connecting…" : "Add"}</button></div>
    </form>
  );
}
