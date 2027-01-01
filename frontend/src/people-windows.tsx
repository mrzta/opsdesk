// The windows about a person: inviting somebody, another device, a new password, and removing.
import { useState } from "preact/hooks";
import { CopyButton, Said, useAct } from "./act";
import { call, currentSession, read } from "./api";
import { names, type Person, useRead } from "./data";
import { APPS, PhoneCode } from "./invite";
import type { MailAccount } from "./mail";
import { ask } from "./modal";

type Reload = () => Promise<unknown>;
type Login = { name: string; password: string };

const server = () => (currentSession()?.address.replace("https://", "") || location.host).replace(/:8090$/, "");

/** What is typed in the app, one below the other. */
const Typed = ({ name, password }: { name: string; password?: string }) => (
  <dl class="typed">
    <dt>Server</dt><dd class="mono">{server()}</dd>
    <dt>Name</dt><dd class="mono">{name}</dd>
    {password && <><dt>Password</dt><dd class="mono">{password}</dd></>}
  </dl>
);

/** Somebody's devices make themselves, when the app signs in. */
function Another({ p, close }: { p: Person; close: () => void }) {
  const [next, setNext] = useState<"" | "code" | "password">("");
  if (next === "code") return <PhoneCode name={p.name} />;
  if (next === "password") return <NewPassword p={p} close={close} />;
  return (
    <div class="flow">
      <section class="way">
        <h3>Android phone or tablet</h3>
        <p>Install the <a href={APPS} target="_blank" rel="noreferrer">OpsDesk app</a> on it, and scan a code.</p>
        <div class="btn-row"><button type="button" class="btn" onClick={() => setNext("code")}>Show the code</button></div>
        <p class="muted">An invitation that you sent {p.name} before stops working then.</p>
      </section>
      <section class="way">
        <h3>Windows PC, Ubuntu or Debian</h3>
        <p>Install the <a href={APPS} target="_blank" rel="noreferrer">OpsDesk app</a> on it, and type the same as on the first device.</p>
        <Typed name={p.name} />
        <p class="muted">The password was shown once, when it was made.</p>
        <div class="btn-row"><button type="button" class="btn secondary" onClick={() => setNext("password")}>Make a new password</button></div>
      </section>
      <p class="muted">Each person can have up to ten devices.</p>
      <div class="btn-row"><button type="button" class="btn secondary" onClick={close}>Done</button></div>
    </div>
  );
}
export const openAnother = (p: Person) => void ask<void>(`Add a device for ${p.name}`, (close) => <Another p={p} close={() => close()} />);

/** Shown once: the server does not keep the password itself. With `email` somebody is new, and is invited there. */
function Login({ name, password, email, close }: Login & { email?: string; close: () => void }) {
  const three = (
    <>
      <Typed name={name} password={password} />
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
      ) : <section class="way"><h3>On a PC</h3><p>Type these three in the app. <strong>The password is shown only now,</strong> so copy it or write it down.</p>{three}</section>}
      <div class="btn-row"><button type="button" class="btn secondary" onClick={close}>Done</button></div>
    </div>
  );
}

function Add({ reload, close }: { reload: Reload; close: () => void }) {
  const act = useAct(reload);
  const mail = useRead(() => read<MailAccount>("mail.view")).data;
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [made, setMade] = useState<Login | null>(null);
  if (made) return <Login {...made} email={email.trim()} close={close} />;
  return (
    <form class="form" autocomplete="off" onSubmit={async (e) => {
      e.preventDefault();
      const r = await act.run(() => call<Login>("people.add", { name, email }), () => "");
      if (r) setMade(r);
    }}>
      <Said act={act} />
      <label class="field"><span>Name</span><input autoFocus required maxLength={32} placeholder="anna" autocomplete="off" autocapitalize="none" spellcheck={false} value={name} onInput={(e) => setName(e.currentTarget.value.toLowerCase())} /><small>Small letters and digits, without spaces.</small></label>
      <label class="field"><span>Email address</span><input type="email" required maxLength={254} placeholder="anna@example.com" autocomplete="off" value={email} onInput={(e) => setEmail(e.currentTarget.value)} /><small>{mail && !mail.host ? "The invitation goes here. Your server has no mail account yet: you can set it up in the next step." : "The invitation is sent here right away."}</small></label>
      <p class="muted">Whoever has the invitation can use your server's internet connection.</p>
      <div class="btn-row">
        <button class="btn" disabled={act.busy || !name.trim() || !email.trim()}>{act.busy ? "Inviting…" : "Invite"}</button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}
export const openAddPerson = (reload: Reload) => void ask<void>("Invite a person", (close) => <Add reload={reload} close={() => close()} />);

function NewPassword({ p, close }: { p: Person; close: () => void }) {
  const act = useAct();
  const [made, setMade] = useState<Login | null>(null);
  if (made) return <Login {...made} close={close} />;
  return (
    <div class="flow">
      <p>The old password stops working. Devices that are set up stay connected. To end those too, turn {p.name} off or remove them.</p>
      <Said act={act} />
      <div class="btn-row">
        <button type="button" class="btn" disabled={act.busy} onClick={async () => {
          const r = await act.run(() => call<Login>("people.password", { name: p.name }), () => "");
          if (r) setMade(r);
        }}>{act.busy ? "Making…" : "Make a new password"}</button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={close}>Cancel</button>
      </div>
    </div>
  );
}
export const openNewPassword = (p: Person) => void ask<void>(`New password for ${p.name}?`, (close) => <NewPassword p={p} close={() => close()} />);

/** Off for a person is off for all their devices, and at once. */
function TurnOff({ p, mine, reload, close }: { p: Person; mine?: string; reload: Reload; close: () => void }) {
  const act = useAct(reload);
  return (
    <div class="flow">
      {mine && <p class="warn">{mine} is the device you are using right now. It loses the VPN at once, and this page with it when you opened it through the VPN.</p>}
      <p>{p.devices.length ? `The server refuses ${names(p.devices.map((d) => d.display))} until you turn ${p.name} on again.` : `${p.name} can not sign in to the apps until you turn them on again.`} Nothing is removed.</p>
      <Said act={act} />
      <div class="btn-row">
        <button type="button" class="btn danger" disabled={act.busy} onClick={async () => (await act.run(() => call("people.switch", { name: p.name, on: false }), () => "")) && close()}>{act.busy ? "Turning off…" : "Turn off"}</button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={close}>Cancel</button>
      </div>
    </div>
  );
}
/** `mine`: the device that this page is open on, when it is theirs. */
export const openTurnOffPerson = (p: Person, mine: string | undefined, reload: Reload) => void ask<void>(`Turn off ${p.name}?`, (close) => <TurnOff p={p} mine={mine} reload={reload} close={() => close()} />);

function Remove({ p, reload, close }: { p: Person; reload: Reload; close: () => void }) {
  const act = useAct(reload);
  return (
    <div class="flow">
      <p>{p.devices.length ? `This also removes ${names(p.devices.map((d) => d.display))}. They lose the VPN at once, and their keys can not come back.` : `${p.name} can not sign in to the apps any more.`}</p>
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
export const openRemovePerson = (p: Person, reload: Reload) => void ask<void>(`Remove ${p.name}?`, (close) => <Remove p={p} reload={reload} close={() => close()} />);
