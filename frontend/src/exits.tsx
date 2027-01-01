// Exit nodes: where a device's internet traffic can leave instead of this server. Private Internet Access
// with your own account, the WireGuard file of any other provider or server, or a device that offers it.
import { Globe, Plus, Server } from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import { Said, useAct } from "./act";
import { call, read } from "./api";
import { failText } from "./crash";
import { count, type Device, type Exit, type Links, names, spell } from "./data";
import { openExitNode } from "./device-windows";
import { Menu } from "./menu";
import { ask } from "./modal";
import { Badge, Waiting } from "./parts";
import { linkTo } from "./route";

type Reload = () => Promise<unknown>;
export const exitNodes = (links: Links) => links.nodes.filter((n) => n.exit || n.provider);

/** The devices whose internet goes out through node, "" for this server, and those that could. */
export function ways(links: Links, devices: Device[], node: string) {
  const may = devices.filter((d) => links.devices.some((x) => x.name === d.name && x.full) && !links.nodes.some((n) => n.exit && n.name === d.name));
  return { here: may.filter((d) => (links.exits[d.name] ?? "") === node), away: may.filter((d) => (links.exits[d.name] ?? "") !== node) };
}

export function Exits({ links, devices, host, reload }: { links: Links | null; devices: Device[]; host: string; reload: Reload }) {
  const nodes = links ? exitNodes(links) : [];
  return (
    <>
      <header class="head">
        <h1 tabIndex={-1}>Exit nodes</h1>
        <button type="button" class="btn" onClick={() => openAddExit(reload)}><Plus size={16} aria-hidden="true" />Add exit node</button>
        <p class="muted lead">Where the internet traffic of a device leaves. Websites see the address of that place.</p>
      </header>
      <div class="card">
        {!links ? <Waiting rows={3} /> : (
          <table class="table exits">
            <thead><tr><th scope="col">Exit node</th><th scope="col">State</th><th scope="col">Used by</th><th class="menu-col"><span class="unseen">Actions</span></th></tr></thead>
            <tbody>
              <ExitRow links={links} devices={devices} reload={reload} host={host} />
              {nodes.map((n) => <ExitRow key={n.name} n={n} links={links} devices={devices} reload={reload} host={host} />)}
            </tbody>
          </table>
        )}
      </div>
      {links && <p class="muted">{nodes.length
        ? "People can also choose an exit node in the OpsDesk app. When one does not answer, its devices have no internet: nothing leaves another way, unless you allowed that."
        : "For now everything leaves from this server. The server, and the company you rent it from, can see which sites your devices visit. To change that, add Private Internet Access or another VPN as an exit node."}</p>}
    </>
  );
}

/** One way out; without `n` it is this server itself. */
function ExitRow({ n, links, devices, host, reload }: { n?: Exit; links: Links; devices: Device[]; host: string; reload: Reload }) {
  const device = n && !n.provider ? devices.find((d) => d.name === n.name) : undefined;
  const name = n ? device?.display ?? n.name : "This server";
  const { here, away } = ways(links, devices, n?.name ?? "");
  const usable = !n || n.exit;
  const who = here.map((d) => d.display);
  const kind = !n ? host || "Your VPN server" : n.provider === "pia" ? `Private Internet Access, ${n.place}` : n.provider ? n.place || "WireGuard file" : device ? "A device of yours" : "Your own server";
  const state = n?.lost ? `No answer for ${spell(n.lost)}` : "Connected";
  const use = who.length ? names(who, 3) : "No devices";
  return (
    <tr>
      <td>
        <div class="cell">
          <span class={`face ${n?.lost ? "lost" : "online"}`}>{n ? <Globe size={18} aria-hidden="true" /> : <Server size={18} aria-hidden="true" />}<i /></span>
          <div class="who">
            <span class="name">{device ? <a href={linkTo("devices", device.name)}>{name}</a> : <strong>{name}</strong>}{!n && <Badge>Default</Badge>}</span>
            <small class="cut">{kind}</small>
            <small class="only-narrow"><span class={n?.lost ? "bad" : "ok"}>{state}</span> · {who.length ? count(who.length, "device") : "No devices"}</small>
            {n?.problem && <small class="warn">{n.problem}</small>}
          </div>
        </div>
      </td>
      <td class="only-wide"><span class={n?.lost ? "bad" : "ok"}>{state}</span></td>
      <td class="only-wide"><span class={who.length ? "" : "muted"} title={who.join(", ")}>{use}</span></td>
      <td class="menu-col">
        <Menu label={`Actions for ${name}`} items={[
          usable && !!away.length && { text: "Choose devices for it", run: () => openUse(n?.name ?? "", name, away, reload) },
          !!device && { text: "Details of this device", run: () => void (location.hash = linkTo("devices", device.name)) },
          // One that a device offers ends with the answer that allowed it; the others are links of this server.
          device?.share?.exit === "on" ? { text: "Stop being an exit node", danger: true, run: () => openExitNode(device, reload) } : !!n && { text: "Remove", danger: true, run: () => void ask<void>(`Remove ${name}?`, (close) => <Remove n={n} who={n.devices.map((d) => devices.find((x) => x.name === d)?.display ?? d)} reload={reload} close={() => close()} />) },
        ]} />
      </td>
    </tr>
  );
}

// ---- an exit node that nobody uses yet

const HIDDEN = "opsdesk-unused";

/** An exit node was added, and no device goes out through any: the step that is easily forgotten. */
export function useUnused(links: Links | null, devices: Device[]) {
  const [hidden, setHidden] = useState(() => { try { return localStorage.getItem(HIDDEN) ?? ""; } catch { return ""; } });
  const n = links && exitNodes(links).find((x) => x.exit && !x.lost && !x.devices.length && !hidden.split(" ").includes(x.name));
  const away = n && ways(links, devices, n.name).away;
  if (!n || !away?.length || Object.values(links.exits).some(Boolean)) return null;
  const hide = () => {
    const now = `${hidden} ${n.name}`.trim();
    setHidden(now);
    try { localStorage.setItem(HIDDEN, now); } catch { /* then it is back after a reload */ }
  };
  return { n, away, hide };
}

// ---- its windows

export const openUse = (node: string, name: string, away: Device[], reload: Reload, all = false) =>
  void ask<void>(node ? `Devices that use ${name}` : "Devices that use this server", (close) => <Use node={node} name={name} away={away} all={all} reload={reload} close={() => close()} />);

/** Send the internet traffic of several devices out here at once. */
function Use({ node, name, away, all, reload, close }: { node: string; name: string; away: Device[]; all: boolean; reload: Reload; close: () => void }) {
  const act = useAct(reload);
  const [picked, setPicked] = useState<string[]>(all ? away.map((d) => d.name) : []);
  const [again, setAgain] = useState<string[] | null>(null);
  if (again) return <div class="flow"><p>Saved. Load the new settings once on {names(again)}: open the device and press <b>Set up again</b>.</p><div class="btn-row"><button type="button" class="btn" onClick={close}>OK</button></div></div>;
  const flip = (d: string) => setPicked(picked.includes(d) ? picked.filter((x) => x !== d) : [...picked, d]);
  return (
    <form class="form" onSubmit={async (e) => {
      e.preventDefault();
      const left = await act.run(async () => {
        const fresh: string[] = [];
        for (const d of away.filter((x) => picked.includes(x.name))) if ((await call<{ new_config: boolean }>("links.set_exit", { device: d.name, node })).new_config) fresh.push(d.display);
        return fresh;
      }, () => "");
      if (left?.length) setAgain(left);
      else if (left) close();
    }}>
      <fieldset class="choices">
        <legend>{node ? `Which devices should use ${name} from now on?` : "Which devices should go out through this server again?"}</legend>
        <div class="picks">
          <label><input type="checkbox" checked={picked.length === away.length} onChange={() => setPicked(picked.length === away.length ? [] : away.map((d) => d.name))} /><span><strong>All of them</strong></span></label>
          {away.map((d) => <label key={d.name}><input type="checkbox" checked={picked.includes(d.name)} onChange={() => flip(d.name)} /><span>{d.display}{d.person && ` (${d.person})`}</span></label>)}
        </div>
      </fieldset>
      <p class="muted">{node
        ? "With the OpsDesk app, a device connects to Private Internet Access by itself, and has no internet for up to a minute. Any other device goes there by way of this server, which can still see the sites it visits."
        : "This server, and the company you rent it from, can then see the sites they visit."}</p>
      <Said act={act} />
      <div class="btn-row">
        <button class="btn" disabled={act.busy || !picked.length}>{act.busy ? "Changing…" : picked.length ? `Change ${count(picked.length, "device")}` : "Change"}</button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

function Remove({ n, who, reload, close }: { n: Exit; who: string[]; reload: Reload; close: () => void }) {
  const act = useAct(reload);
  return (
    <div class="flow">
      <p>{who.length ? `${names(who)} ${who.length === 1 ? "uses" : "use"} it. A device with the OpsDesk app has no internet until you or its owner choose another exit node. Any other device goes out through this server from now on, which can then see the sites it visits.` : "No device uses it now."}</p>
      <Said act={act} />
      <div class="btn-row">
        <button type="button" class="btn danger" disabled={act.busy} onClick={async () => (await act.run(() => call("links.provider_remove", { name: n.name }), () => "")) && close()}>{act.busy ? "Removing…" : "Remove"}</button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={close}>Cancel</button>
      </div>
    </div>
  );
}

type Places = { places: { id: string; name: string }[]; account: boolean };
export const openAddExit = (reload: Reload) => void ask<void>("Add an exit node", (close) => <Add reload={reload} close={() => close()} />);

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
        <label><input type="radio" name="from" checked={from === "file"} onChange={() => setFrom("file")} /><span><strong>WireGuard file</strong><small>From another provider, or a server of your own.</small></span></label>
      </fieldset>
      {from === "pia" ? (
        <>
          {saved ? (
            <p class="muted">Your saved account is used. <button type="button" class="link" onClick={() => setOther(true)}>Use another one</button></p>
          ) : (
            <>
              <label class="field"><span>PIA username</span><input value={v.username} placeholder="p1234567" autocomplete="off" autocapitalize="none" spellcheck={false} onInput={set("username")} /></label>
              <label class="field"><span>PIA password</span><input type="password" value={v.password} autocomplete="new-password" onInput={set("password")} /><small>Kept encrypted on your server, and only sent to Private Internet Access.</small></label>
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
            <small>Make one for this server only, not one that a device already uses.</small>
          </label>
          <label class="field"><span>Name</span><input value={v.name} maxLength={32} placeholder="Mullvad-Sweden" autocomplete="off" onInput={set("name")} /></label>
        </>
      )}
      <div class="btn-row">
        <button class="btn" disabled={act.busy || !ready}>{act.busy ? "Connecting…" : "Add"}</button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}
