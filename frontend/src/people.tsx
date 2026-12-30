// The people who may connect with the apps, each with a name and a password that the server makes up, and their devices.
import { Plus } from "lucide-preact";
import { useState } from "preact/hooks";
import { CopyButton, Said, useAct } from "./act";
import { call, read, currentSession } from "./api";
import { type Device, type Links, moment, type Person, useRead } from "./data";
import { DeviceRow } from "./devices";
import { APPS, openInvite, PhoneCode } from "./invite";
import type { MailAccount } from "./mail";
import { Menu } from "./menu";
import { ask } from "./modal";
import { openReach, reachText } from "./reach";

type Reload = () => Promise<unknown>;
type All = { people: Person[] | null; devices: Device[]; links: Links | null; reload: Reload };
export const openAddPerson = (reload: Reload) => void ask<void>("Add a person", (close) => <Add reload={reload} close={() => close()} />);

const MANY = 8; // from here on there is a box to search in

export function People({ people, devices, links, reload, loading }: All & { loading: boolean }) {
  const [all, setAll] = useState(false);
  const [find, setFind] = useState("");
  const whose = new Map((people ?? []).flatMap((p) => p.devices.map((d) => [d.name, p.name] as const)));
  const fits = (...words: string[]) => words.some((w) => w.toLowerCase().includes(find.trim().toLowerCase()));
  const shown = devices.filter((d) => fits(d.display, d.ip, whose.get(d.name) ?? ""));
  const others = shown.filter((d) => !whose.has(d.name));
  const rows = (list: Device[]) => <ul class="rows">{list.map((d) => <DeviceRow key={d.name} d={d} links={links} reload={reload} />)}</ul>;
  return (
    <section aria-labelledby="people">
      <header class="sub-head">
        <h2 id="people">People & Devices</h2>
        {people && <span class="chip" title="People, devices">{people.length} · {devices.length}</span>}
        <div class="segments" role="group" aria-label="Show">
          <button type="button" aria-pressed={!all} onClick={() => setAll(false)}>By person</button>
          <button type="button" aria-pressed={all} onClick={() => setAll(true)}>All devices</button>
        </div>
      </header>
      {devices.length > MANY && <input type="search" placeholder="Find a person or device" aria-label="Find a person or device" value={find} onInput={(e) => setFind(e.currentTarget.value)} />}
      {loading && <p class="muted" role="status">Loading…</p>}
      {people && !people.length && !devices.length && (
        <div class="card empty">
          <p>Give somebody a name and a password, also yourself. In the app they type your server and these two, and are connected. They can choose the exit node, and nothing else.</p>
          <button type="button" class="btn" onClick={() => openAddPerson(reload)}><Plus size={16} aria-hidden="true" />Add the first person</button>
        </div>
      )}
      {all ? !!shown.length && <div class="card">{rows(shown)}</div> : (
        <>
          {people?.filter((p) => fits(p.name, ...p.devices.map((d) => d.display))).map((p) => (
            <div class="card" key={p.name}>
              <PersonHead p={p} reload={reload} />
              {rows(shown.filter((d) => whose.get(d.name) === p.name))}
            </div>
          ))}
          {!!others.length && <div class="card">{!!people?.length && <div class="person"><strong>Other devices</strong><small>Set up with a code or a file, not with somebody's name</small></div>}{rows(others)}</div>}
        </>
      )}
      {!!find && !shown.length && <p class="muted">Nothing is called that.</p>}
    </section>
  );
}

const inviteText = (i: NonNullable<Person["invite"]>) =>
  i.state === "used" ? `Invitation used ${moment(i.used)}${i.used_from ? ` from ${i.used_from}` : ""}`
    : i.state === "active" ? `Invitation not used yet, works until ${moment(i.expires)}` : "Invitation ended before it was used";

function PersonHead({ p, reload }: { p: Person; reload: Reload }) {
  const act = useAct(reload);
  const online = p.devices.filter((d) => d.state === "online").length;
  const turn = (on: boolean) => void act.run(() => call("people.switch", { name: p.name, on }), () => "");
  return (
    <div class={p.on ? "person" : "person off"}>
      <span class={online ? "face round online" : "face round"} aria-hidden="true">{p.name.slice(0, 2).toUpperCase()}<i /></span>
      <div class="who">
        <span class="name"><strong>{p.name}</strong>{!p.on && <span class="chip warn">Switched off</span>}</span>
        {p.email && <small>{p.email}</small>}
        <small>{p.devices.length ? `${p.devices.length} ${p.devices.length === 1 ? "device" : "devices"} · ${online} online` : "Has not signed in yet"}</small>
        {p.invite && p.on && <small title={p.invite.used ? "Was that not them? Press Remove, and invite them again." : undefined}>{inviteText(p.invite)}</small>}
        {p.reach.mode && <small>Reaches {reachText(p.reach, false, p.name)}</small>}
        {act.error && <small class="error" role="alert">{act.error}</small>}
      </div>
      {p.on
        ? <button type="button" class="btn quiet" aria-label={`Another device for ${p.name}`} onClick={() => void ask<void>(`Another device for ${p.name}`, (close) => <Another p={p} close={() => close()} />)}><Plus size={16} aria-hidden="true" />Device</button>
        : <button type="button" class="btn secondary" disabled={act.busy} onClick={() => turn(true)}>Switch on</button>}
      <Menu label={`More for ${p.name}`} items={[
        p.on && { text: "Invite by mail or link", run: () => openInvite({ name: p.name, display: p.name, person: true, email: p.email }) },
        { text: "What they may reach", run: () => openReach({ person: p }, reload) },
        { text: "New password", run: () => void ask<void>(`New password for ${p.name}?`, (close) => <NewPassword p={p} close={() => close()} />) },
        p.on && { text: "Switch off", run: () => turn(false) },
        { text: "Remove", danger: true, run: () => void ask<void>(`Remove ${p.name}?`, (close) => <Remove p={p} reload={reload} close={() => close()} />) },
      ]} />
    </div>
  );
}

/** Somebody's devices make themselves, when the app signs in. */
function Another({ p, close }: { p: Person; close: () => void }) {
  const [fresh, setFresh] = useState(false);
  const [code, setCode] = useState(false);
  if (code) return <PhoneCode name={p.name} />;
  if (fresh) return <NewPassword p={p} close={close} />;
  return (
    <div class="flow">
      <p><strong>An Android phone:</strong> it scans a code, and is connected.</p>
      <div class="btn-row"><button type="button" class="btn" onClick={() => setCode(true)}>Show the code</button></div>
      <p class="muted">An invitation that you sent {p.name} before ends then.</p>
      <p><strong>A PC:</strong> install the app on it, <a href={APPS} target="_blank" rel="noreferrer">for Windows or Ubuntu</a>, and type the same three as before. Up to ten devices for each person.</p>
      <p>Server</p><p class="mono box">{server()}</p>
      <p>Name</p><p class="mono box">{p.name}</p>
      <p class="muted">The password was shown once, when it was made.</p>
      <div class="btn-row">
        <button type="button" class="btn secondary" onClick={close}>Done</button>
        <button type="button" class="btn secondary" onClick={() => setFresh(true)}>Password forgotten</button>
      </div>
    </div>
  );
}

const server = () => (currentSession()?.address.replace("https://", "") || location.host).replace(/:8090$/, "");

/** Shown once: the server does not keep the password itself. With `email` somebody is new, and is invited there. */
function Login({ name, password, email, close }: { name: string; password: string; email?: string; close: () => void }) {
  const three = (
    <>
      <p>Server</p><p class="mono box">{server()}</p>
      <p>Name</p><p class="mono box">{name}</p>
      <p>Password</p><p class="mono box">{password}</p>
      <div class="btn-row"><CopyButton text={`Server: ${server()}\nName: ${name}\nPassword: ${password}`} label="Copy all three" /></div>
    </>
  );
  return (
    <div class="flow">
      <PhoneCode name={name} email={email} />
      {email ? (
        <details>
          <summary>Type it by hand instead, on a PC</summary>
          <div class="flow"><p class="muted">The password is shown only now. It ends when the invitation is opened in a browser, which shows a new one.</p>{three}</div>
        </details>
      ) : <><p><strong>On a PC:</strong> type these three in the app. The password is shown only now, so copy it or write it down.</p>{three}</>}
      <div class="btn-row"><button type="button" class="btn secondary" onClick={close}>Done</button></div>
    </div>
  );
}

function Add({ reload, close }: { reload: Reload; close: () => void }) {
  const act = useAct(reload);
  const mail = useRead(() => read<MailAccount>("mail.view")).data;
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [made, setMade] = useState<{ name: string; password: string } | null>(null);
  if (made) return <Login {...made} email={email.trim()} close={close} />;
  return (
    <form class="form" autocomplete="off" onSubmit={async (e) => {
      e.preventDefault();
      const r = await act.run(() => call<{ name: string; password: string }>("people.add", { name, email }), () => "");
      if (r) setMade(r);
    }}>
      <Said act={act} />
      <label class="field"><span>Name</span><input autoFocus required maxLength={32} placeholder="anna" autocomplete="off" autocapitalize="none" spellcheck={false} value={name} onInput={(e) => setName(e.currentTarget.value.toLowerCase())} /></label>
      <label class="field"><span>Email address</span><input type="email" required maxLength={254} placeholder="anna@example.com" autocomplete="off" value={email} onInput={(e) => setEmail(e.currentTarget.value)} /><small>{mail && !mail.host ? "The invitation goes here. Your server has no mail account yet: you set it up in the next step." : "The invitation goes here at once."}</small></label>
      <p class="muted">Whoever has the invitation can use your server's internet connection.</p>
      <div class="btn-row"><button class="btn" disabled={act.busy || !name.trim() || !email.trim()}>{act.busy ? "Adding…" : "Add and invite"}</button></div>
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
