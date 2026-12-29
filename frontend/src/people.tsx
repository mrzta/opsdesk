// The people who may connect with the apps: each has a name and a password that the server makes up. More they can not do.
import { Plus, RefreshCw, Trash2, User } from "lucide-preact";
import { useState } from "preact/hooks";
import { CopyButton, Said, Switch, useAct } from "./act";
import { call } from "./api";
import type { Person } from "./data";
import { ask } from "./modal";

type Reload = () => Promise<unknown>;

export function People({ people, reload }: { people: Person[] | null; reload: Reload }) {
  const add = () => void ask<void>("Add a person", (close) => <Add reload={reload} close={() => close()} />);
  return (
    <section class="card" aria-labelledby="people">
      <header>
        <h2 id="people">People</h2>
        <button type="button" class="btn" onClick={add}><Plus size={16} aria-hidden="true" />Add</button>
      </header>
      {people && !people.length && (
        <p class="muted pad">Give somebody a name and a password, also yourself. In the app they type your server and these two, and are connected. They can choose the exit node, and nothing else.</p>
      )}
      <ul class="rows">{people?.map((p) => <PersonRow key={p.name} p={p} reload={reload} />)}</ul>
    </section>
  );
}

function PersonRow({ p, reload }: { p: Person; reload: Reload }) {
  const act = useAct(reload);
  const online = p.devices.filter((d) => d.state === "online").length;
  return (
    <li class={p.on ? "row" : "row off"}>
      <span class={online ? "face online" : "face"}><User size={20} aria-hidden="true" /><i /></span>
      <div class="who">
        <strong class="name">{p.name}</strong>
        <small>
          <span>{!p.on ? "Switched off" : !p.devices.length ? "Has not signed in yet" : `${p.devices.length} ${p.devices.length === 1 ? "device" : "devices"}, ${online} online`}</span>
          {!!p.devices.length && <span>{p.devices.map((d) => d.display).join(", ")}</span>}
        </small>
        {act.error && <small class="warn" role="alert">{act.error}</small>}
      </div>
      <div class="acts">
        <Switch on={p.on} label={`${p.name} may connect`} busy={act.busy} onChange={(on) => void act.run(() => call("people.switch", { name: p.name, on }), () => "")} />
        <button type="button" class="icon" title="New password" aria-label={`New password for ${p.name}`} onClick={() => void ask<void>(`New password for ${p.name}?`, (close) => <NewPassword p={p} close={() => close()} />)}>
          <RefreshCw size={17} aria-hidden="true" />
        </button>
        <button type="button" class="icon danger" title="Remove" aria-label={`Remove ${p.name}`} onClick={() => void ask<void>(`Remove ${p.name}?`, (close) => <Remove p={p} reload={reload} close={() => close()} />)}>
          <Trash2 size={17} aria-hidden="true" />
        </button>
      </div>
    </li>
  );
}

/** Shown once: the server does not keep the password itself. */
function Login({ name, password, close }: { name: string; password: string; close: () => void }) {
  const server = location.host.replace(/:8090$/, "");
  return (
    <div class="flow">
      <p>These three are typed in the app, on Windows or Android. The password is shown only now, so copy it or write it down.</p>
      <p>Server</p><p class="mono">{server}</p>
      <p>Name</p><p class="mono">{name}</p>
      <p>Password</p><p class="mono">{password}</p>
      <div class="btn-row">
        <CopyButton text={`Server: ${server}\nName: ${name}\nPassword: ${password}`} label="Copy all three" primary />
        <button type="button" class="btn secondary" onClick={close}>Done</button>
      </div>
    </div>
  );
}

function Add({ reload, close }: { reload: Reload; close: () => void }) {
  const act = useAct(reload);
  const [name, setName] = useState("");
  const [made, setMade] = useState<{ name: string; password: string } | null>(null);
  if (made) return <Login {...made} close={close} />;
  return (
    <form class="form" autocomplete="off" onSubmit={async (e) => {
      e.preventDefault();
      const r = await act.run(() => call<{ name: string; password: string }>("people.add", { name }), () => "");
      if (r) setMade(r);
    }}>
      <Said act={act} />
      <label class="field"><span>Name</span><input autoFocus required maxLength={32} placeholder="anna" autocomplete="off" autocapitalize="none" spellcheck={false} value={name} onInput={(e) => setName(e.currentTarget.value.toLowerCase())} /></label>
      <p class="muted">The server makes the password. Whoever has it can use your server's internet connection.</p>
      <div class="btn-row"><button class="btn" disabled={act.busy || !name.trim()}>{act.busy ? "Adding…" : "Add"}</button></div>
    </form>
  );
}

function NewPassword({ p, close }: { p: Person; close: () => void }) {
  const act = useAct();
  const [made, setMade] = useState<{ name: string; password: string } | null>(null);
  if (made) return <Login {...made} close={close} />;
  return (
    <div class="flow">
      <p>The old password stops working. Devices that are set up stay connected; to end those too, switch {p.name} off or remove them.</p>
      <Said act={act} />
      <div class="btn-row">
        <button type="button" class="btn" disabled={act.busy} onClick={async () => {
          const r = await act.run(() => call<{ name: string; password: string }>("people.password", { name: p.name }), () => "");
          if (r) setMade(r);
        }}>Make a new one</button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={close}>Cancel</button>
      </div>
    </div>
  );
}

function Remove({ p, reload, close }: { p: Person; reload: Reload; close: () => void }) {
  const act = useAct(reload);
  return (
    <div class="flow">
      <p>{p.devices.length ? `This also removes ${p.devices.map((d) => d.display).join(", ")}. They are disconnected at once.` : `${p.name} can not sign in to the apps any more.`}</p>
      <Said act={act} />
      <div class="btn-row">
        <button type="button" class="btn danger" disabled={act.busy} onClick={async () => {
          const r = await act.run(() => call<{ warnings: string[] }>("people.remove", { name: p.name }), (x) => x.warnings.join(" "));
          if (r && !r.warnings.length) close();
        }}>{act.busy ? "Removing…" : "Remove"}</button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={close}>Cancel</button>
      </div>
    </div>
  );
}
