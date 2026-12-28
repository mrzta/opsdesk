// Exit nodes: where a device's internet traffic can leave instead of this server. Private Internet Access
// with your own account, or the WireGuard file of any other provider or server.
import { Globe, Plus, Trash2 } from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import { Said, useAct } from "./act";
import { call, read } from "./api";
import { failText } from "./crash";
import type { Exit, Links } from "./data";
import { ask } from "./modal";

type Reload = () => Promise<unknown>;
const kind = (n: Exit) => (n.provider === "pia" ? `Private Internet Access, ${n.place}` : n.provider ? n.place || "WireGuard file" : "Your own server");

/** `shown`: what each device is called on the page. */
export function Exits({ links, shown, reload }: { links: Links | null; shown: Record<string, string>; reload: Reload }) {
  const nodes = (links?.nodes.filter((n) => n.exit || n.provider) ?? []).map((n) => ({ ...n, devices: n.devices.map((d) => shown[d] ?? d) }));
  const add = () => void ask<void>("Add an exit node", (close) => <Add reload={reload} close={() => close()} />);
  return (
    <section class="card" aria-labelledby="exits">
      <header>
        <h2 id="exits">Exit nodes</h2>
        <button type="button" class="btn" onClick={add}><Plus size={16} aria-hidden="true" />Add</button>
      </header>
      {links && !nodes.length && <p class="muted pad">Your devices go out to the internet through this server, so it and the company you rent it from can see which sites you visit. Add Private Internet Access or another VPN to change that, then choose it on each device.</p>}
      <ul class="rows">
        {nodes.map((n) => (
          <li class="row" key={n.name}>
            <span class={`face ${n.lost ? "lost" : "online"}`}><Globe size={20} aria-hidden="true" /><i /></span>
            <div class="who">
              <strong class="name">{n.name}</strong>
              <small><span>{kind(n)}</span><span>{n.lost ? "Not answering" : "Connected"}</span>{!!n.devices.length && <span>Used by {n.devices.join(", ")}</span>}</small>
              {!n.devices.length && <small class="warn">Added, but no device uses it yet. Choose it on each device: in the app under <b>Going out through</b>, or in the list of devices.</small>}
              {n.problem && <small class="warn">{n.problem}</small>}
            </div>
            <div class="acts">
              <button type="button" class="icon danger" title="Remove" aria-label={`Remove ${n.name}`} onClick={() => void ask<void>(`Remove ${n.name}?`, (close) => <Remove n={n} reload={reload} close={() => close()} />)}>
                <Trash2 size={17} aria-hidden="true" />
              </button>
            </div>
          </li>
        ))}
      </ul>
    </section>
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
