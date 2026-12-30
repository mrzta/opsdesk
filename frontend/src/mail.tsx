// Settings of the mail: the owner's own account, and what there is news about.
import { useState } from "preact/hooks";
import { Said, Switch, useAct } from "./act";
import { call, read } from "./api";
import { useRead } from "./data";

export type MailAccount = { host: string; port: number; user: string; has_password: boolean; from: string; to: string; on: string[]; waiting: number; problem: string };

const NEWS = [
  { id: "exit", title: "Exit nodes", text: "One has not answered for 5 minutes, or is back" },
  { id: "device", title: "Devices", text: "A new one was added, or the time of one is up" },
  { id: "signin", title: "Signing in to this page", text: "Says when, from which address and with which browser" },
  { id: "update", title: "This server", text: "A new version of OpsDesk is out, or the certificate for its name can not be renewed" },
];
type Typed = { host: string; port: string; user: string; password: string; from: string; to: string };

/** With `saved` it is only the form, in a window of its own: it hears where the test mail went. */
export function Mail({ saved }: { saved?: (to: string) => void }) {
  const { data, error, again } = useRead(() => read<MailAccount>("mail.view"));
  const act = useAct(again);
  const [v, setV] = useState<Typed | null>(null); // null: nothing is being changed
  const has = !!data?.host;
  const edit = () => setV({ host: data!.host, port: String(data!.port || 587), user: data!.user, password: "", from: data!.from, to: data!.to });
  const now: Typed = v ?? { host: "", port: "587", user: "", password: "", from: "", to: "" };
  const own = now.user.includes("@") ? now.user : ""; // mostly all three are the same address
  const put = (change: Partial<Typed>) => setV({ ...now, ...change });
  const save = async (e: Event) => {
    e.preventDefault();
    const sent = { host: now.host, port: Number(now.port) || 0, user: now.user, password: now.password, from: now.from || own, to: now.to || own };
    const r = await act.run(() => call<{ to: string }>("mail.save", sent), (x) => `Saved. A test mail is on its way to ${x.to}.`);
    if (!r) return;
    setV(null);
    saved?.(r.to);
  };
  const turn = (id: string, on: boolean) => void act.run(() => call("mail.choose", { on: NEWS.map((n) => n.id).filter((x) => (x === id ? on : data!.on.includes(x))) }));
  const form = data && (
    <form class="form" autocomplete="off" onSubmit={(e) => void save(e)}>
      <div class="pair">
        <label class="field"><span>Mail server for sending</span><input required list="mail-servers" placeholder="smtp.example.com" autocapitalize="off" spellcheck={false} value={now.host} onInput={(e) => put({ host: e.currentTarget.value })} /></label>
        <label class="field"><span>Port</span><input required inputMode="numeric" maxLength={5} value={now.port} onInput={(e) => put({ port: e.currentTarget.value })} /></label>
      </div>
      <datalist id="mail-servers"><option value="smtp.gmail.com">Gmail</option><option value="smtp.mail.me.com">iCloud</option><option value="smtp.mail.yahoo.com">Yahoo</option></datalist>
      <label class="field"><span>Name</span><input placeholder="you@example.com" autocomplete="off" autocapitalize="off" spellcheck={false} value={now.user} onInput={(e) => put({ user: e.currentTarget.value })} /><small>Mostly your whole mail address.</small></label>
      <label class="field">
        <span>Password</span>
        <input type="password" autocomplete="new-password" placeholder={data.has_password ? "Unchanged" : ""} value={now.password} onInput={(e) => put({ password: e.currentTarget.value })} />
        <small>Gmail, iCloud and Yahoo want an app password, which you make in your account there. It is kept encrypted, and in no backup.</small>
      </label>
      <div class="pair even">
        <label class="field"><span>Sent from</span><input type="email" required={!own} placeholder={own || "vpn@example.com"} value={now.from} onInput={(e) => put({ from: e.currentTarget.value })} /></label>
        <label class="field"><span>{saved ? "Test mail goes to" : "News goes to"}</span><input type="email" required={!own} placeholder={own || "you@example.com"} value={now.to} onInput={(e) => put({ to: e.currentTarget.value })} /></label>
      </div>
      <div class="btn-row">
        <button class="btn" disabled={act.busy || !v}>{act.busy ? "Sending a test mail…" : "Save and send a test mail"}</button>
        {has && <button type="button" class="btn secondary" disabled={act.busy} onClick={() => setV(null)}>Cancel</button>}
        {has && <button type="button" class="btn danger" disabled={act.busy} onClick={async () => { if (await act.run(() => call("mail.remove", {}), () => "Removed. No mails are sent any more.")) setV(null); }}>Remove</button>}
      </div>
    </form>
  );
  if (saved) {
    return (
      <div class="flow">
        <p class="muted">With a mail account of yours the server can send invitations. You do this once, and can change it under Settings. It is always encrypted on the way, but your mail provider can read it.</p>
        {error && <p class="error" role="alert">{error}</p>}
        <Said act={act} />
        {form}
      </div>
    );
  }
  return (
    <section>
      <h3>Mail</h3>
      <p class="muted">Your server can send you news, and invitations to others, with a mail account of yours. It is always encrypted on the way, but your mail provider can read it.</p>
      {error && <p class="error" role="alert">{error}</p>}
      <Said act={act} />
      {!!data?.problem && <p class="warn" role="status">The last mail could not be sent, and the server tries again: {data.problem}</p>}
      {data && has && !v && (
        <>
          <div class="line">
            <span><strong>Mails go to {data.to}</strong><small>From {data.from}, through {data.host}</small></span>
            <button type="button" class="btn secondary" disabled={act.busy} onClick={edit}>Change</button>
          </div>
          <h4>Send me news about</h4>
          {NEWS.map((n) => (
            <div class="line" key={n.id}>
              <span><strong>{n.title}</strong><small>{n.text}</small></span>
              <Switch on={data.on.includes(n.id)} label={`News about: ${n.title}`} busy={act.busy} onChange={(on) => turn(n.id, on)} />
            </div>
          ))}
        </>
      )}
      {data && (!has || v) && form}
    </section>
  );
}
