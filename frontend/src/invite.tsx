// A link that works once: it sets up a device, or gives a person their password for the apps. To copy, or to send by mail.
import { useState } from "preact/hooks";
import { CopyButton, Said, useAct } from "./act";
import { call, read } from "./api";
import { useRead } from "./data";
import { Mail, type MailAccount } from "./mail";
import { ask } from "./modal";
import { ReachLine } from "./reach";

type Who = { name: string; display: string; person?: boolean };

// An address that only works at home, or in the VPN.
const INSIDE = /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|localhost$)/.test(location.hostname);

function Ready({ who, token }: { who: Who; token: string }) {
  const { data, again } = useRead(() => read<MailAccount>("mail.view"));
  const act = useAct();
  const [to, setTo] = useState("");
  const [at, setAt] = useState(location.origin);
  const address = at.trim().replace(/\/+$/, "");
  const send = (e: Event) => {
    e.preventDefault();
    void act.run(() => call<{ to: string }>("mail.invite", { token, to, address }), (r) => `Sent to ${r.to}.`);
  };
  // Over this window, so that the link that was just made is not lost.
  const setUp = async () => {
    const own = await ask<string>("Set up mail", (close) => <Mail saved={close} />);
    if (own) void act.run(again, () => `Mail is set up, and a test mail is on its way to ${own}. Now type who gets the invitation.`);
  };
  return (
    <div class="flow">
      <p class="muted">{who.person
        ? `Send this to ${who.display}. It works once: the page makes a new password then, and shows it with the server and the name for the app. Their old password works until that moment.`
        : "Open this on the device, or send it to whoever uses it. It works once, and the page shows their QR code and file."}</p>
      {INSIDE && (
        <label class="field">
          <span>Address of this page</span>
          <input inputMode="url" autocapitalize="off" spellcheck={false} value={at} onInput={(e) => setAt(e.currentTarget.value)} />
          <small class="warn">You opened this page at {location.hostname}, which only works in your own network or VPN. Is the link for somebody elsewhere? Then type the address that works there.</small>
        </label>
      )}
      <p class="mono box">{`${address}/i/${token}`}</p>
      <div class="btn-row"><CopyButton text={`${address}/i/${token}`} label="Copy the link" primary /></div>
      <Said act={act} />
      {data && (data.host ? (
        <form class="form" onSubmit={send}>
          <label class="field"><span>Or send it by mail to</span><input type="email" required placeholder="anna@example.com" autocomplete="off" value={to} onInput={(e) => setTo(e.currentTarget.value)} /></label>
          <div class="btn-row"><button class="btn secondary" disabled={act.busy || !to.trim()}>{act.busy ? "Sending…" : "Send"}</button></div>
        </form>
      ) : (
        <>
          <p class="muted">Do you want to send it by mail from here? Your server needs a mail account for that, once.</p>
          <div class="btn-row"><button type="button" class="btn secondary" onClick={() => void setUp()}>Set up mail</button></div>
        </>
      ))}
    </div>
  );
}

export function Invite({ who }: { who: Who }) {
  const act = useAct();
  const [token, setToken] = useState("");
  const [ttl, setTtl] = useState("24h");
  if (token) return <Ready who={who} token={token} />;
  return (
    <form class="form" onSubmit={async (e) => {
      e.preventDefault();
      const r = await act.run(() => call<{ token: string }>(who.person ? "people.invite" : "invites.create", { name: who.name, ttl }), () => "");
      if (r) setToken(r.token);
    }}>
      <p class="muted">{who.person ? `A link that lets ${who.display} set up the app, without you having to tell them a password.` : `A link that sets up ${who.display} once.`} A link you made before for {who.person ? "them" : "it"} stops working.</p>
      <ReachLine name={who.name} person={who.person} />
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

export const openInvite = (who: Who) => void ask<void>(who.person ? `Invite ${who.display}` : `Link for ${who.display}`, () => <Invite who={who} />);
