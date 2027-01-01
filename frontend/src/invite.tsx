// An invitation that works once: it sets up a device, or the app of a person. As a code to scan, and as a link to copy or to send by mail.
import { useEffect, useRef, useState } from "preact/hooks";
import { CopyButton, Said, useAct } from "./act";
import { call, currentSession, read } from "./api";
import { confirmed } from "./confirm-you";
import { failText } from "./crash";
import { readHost, useRead } from "./data";
import { Mail, type MailAccount } from "./mail";
import { ask } from "./modal";
import { ReachLine } from "./reach";

export const APPS = "https://github.com/mrzta/opsdesk-vpn/releases/latest";
type Who = { name: string; display: string; person?: boolean; email?: string };

// An address that only works at home, or in the VPN.
const inside = (host: string) => /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|\[?f[cde]|localhost$)/i.test(host);
const INSIDE = inside(location.hostname);

/** The invitation as a link and as a code, which say the same: the server makes both. With `brief` there is only the code, for a phone beside this
 * screen. With `auto` the invitation goes to the mail address of the person by itself, once. */
export function Ready({ who, token, brief, auto }: { who: Who; token: string; brief?: boolean; auto?: boolean }) {
  const { data, again } = useRead(() => read<MailAccount>("mail.view"));
  const act = useAct();
  const [to, setTo] = useState(who.email ?? "");
  const named = currentSession()?.address ?? ""; // it works from everywhere, and without a warning
  const guess = INSIDE && !named;
  const [at, setAt] = useState(named || (INSIDE ? "" : location.origin)); // "": not known yet
  const [made, setMade] = useState<{ link: string; svg: string } | null>(null);
  const [error, setError] = useState("");
  const [known, setKnown] = useState(!guess); // the address is one for outside, and nobody is just typing it
  const [sent, setSent] = useState(false);
  const tried = useRef(false);
  // Opened at home or through the VPN: a new phone is in neither, so begin with the address that devices connect to.
  useEffect(() => {
    if (!guess) return;
    readHost().then((host) => {
      const outside = !!host && !inside(host);
      setAt(outside ? `https://${host.includes(":") ? `[${host}]` : host}${location.port ? `:${location.port}` : ""}` : location.origin);
      setKnown(outside);
    }, () => setAt(location.origin));
  }, []);
  useEffect(() => {
    if (!at) return;
    let old = false;
    const wait = setTimeout(() => {
      call<{ link: string; svg: string }>("invites.link", { token, address: at }).then((r) => old || (setMade(r), setError("")), (e) => old || (setMade(null), setError(failText(e))));
    }, made || error ? 400 : 0); // not for every letter that is typed
    return () => ((old = true), clearTimeout(wait));
  }, [at, token]);
  const mailIt = async () => {
    if (await act.run(() => call<{ to: string }>("mail.invite", { token, to, address: at }), (r) => `The invitation is on its way to ${r.to}.`)) setSent(true);
  };
  const send = (e: Event) => {
    e.preventDefault();
    void mailIt();
  };
  useEffect(() => {
    if (!auto || tried.current || !data?.host || !made || !known) return;
    tried.current = true;
    void mailIt();
  }, [data, made, known]);
  // Over this window, so that the link that was just made is not lost.
  const setUp = async () => {
    const own = await ask<string>("Set up mail", (close) => <Mail saved={close} />);
    if (own && auto) void again(); // and then it goes out
    else if (own) void act.run(again, () => `Mail is set up, and a test mail is on its way to ${own}. Now type who gets the invitation.`);
  };
  return (
    <div class="flow">
      {auto && data && !data.host && (
        <>
          <p class="warn" role="status">The invitation can not go to {to} yet, because your server has no mail account. You set that up once.</p>
          <div class="btn-row"><button type="button" class="btn" onClick={() => void setUp()}>Set up mail and send it</button></div>
        </>
      )}
      {auto && !!data?.host && (
        <>
          {act.busy && <p class="muted" role="status">Sending the invitation to {to}…</p>}
          <Said act={act} />
          {!act.busy && !sent && (tried.current || !known) && <div class="btn-row"><button type="button" class="btn" disabled={!made} onClick={() => void mailIt()}>{tried.current ? "Send it again" : `Send the invitation to ${to}`}</button></div>}
        </>
      )}
      <p><strong>{auto ? "Or right here, on an Android phone:" : "On an Android phone:"}</strong> open the OpsDesk VPN app, press <strong>Scan the code</strong>, and it is connected. {brief && <a href={APPS} target="_blank" rel="noreferrer">Get the app</a>}</p>
      <div class="flow center">
        {made && !made.svg ? <p class="error" role="alert">Your server could not draw the code. The link does the same.</p> : made ? <img class="qr" src={`data:image/svg+xml,${encodeURIComponent(made.svg)}`} alt={`Code of the invitation for ${who.display}`} /> : <div class="qr wait" role="status" aria-label="Loading" />}
      </div>
      {error && <p class="error" role="alert">{error}</p>}
      {guess && (
        <label class="field">
          <span>Address in the code</span>
          <input inputMode="url" autocapitalize="off" spellcheck={false} value={at} onInput={(e) => (setAt(e.currentTarget.value), setKnown(false))} />
          <small class="warn">You opened this page at {location.hostname}, which only works in your own network or VPN. Is this the address where the phone reaches this page?</small>
        </label>
      )}
      {brief && made?.svg ? <p class="muted">The code {auto && "and the mail are the same invitation, which "}works once, for {auto ? "3 days" : "24 hours"}. Whoever has it can use your VPN as {who.display}.</p> : (
        <>
          <p class="muted">{who.person
            ? `Or send the link to ${who.display}. It does the same as the code, and works once. In the app it goes where it asks for the server. Opened in a browser it shows a new password, and the old one stops working.`
            : "Or send the link to whoever uses the device. It does the same as the code, and works once. Opened in a browser it shows a code and a file for the WireGuard app."}</p>
          <p class="mono box">{made?.link ?? "…"}</p>
          <div class="btn-row"><CopyButton text={made?.link ?? ""} label="Copy the link" primary /></div>
          <Said act={act} />
          {data && (data.host ? (
            <form class="form" onSubmit={send}>
              <label class="field"><span>Or send it by mail to</span><input type="email" required placeholder="anna@example.com" autocomplete="off" value={to} onInput={(e) => setTo(e.currentTarget.value)} /></label>
              <div class="btn-row"><button class="btn secondary" disabled={act.busy || !made || !to.trim()}>{act.busy ? "Sending…" : "Send"}</button></div>
            </form>
          ) : (
            <>
              <p class="muted">To send it by mail from here, your server needs a mail account of yours. You set that up once.</p>
              <div class="btn-row"><button type="button" class="btn secondary" onClick={() => void setUp()}>Set up mail</button></div>
            </>
          ))}
        </>
      )}
    </div>
  );
}

/** A code for a phone that is beside this screen, made at once. With a mail address the same invitation goes there too. */
export function PhoneCode({ name, email }: { name: string; email?: string }) {
  const { data, error } = useRead(() => call<{ token: string }>("people.invite", { name, ttl: email ? "3d" : "24h" }));
  if (error) return <p class="error" role="alert">{error}</p>;
  return data ? <Ready who={{ name, display: name, person: true, email }} token={data.token} brief auto={!!email} /> : <div class="qr wait" role="status" aria-label="Loading" />;
}

export function Invite({ who }: { who: Who }) {
  const act = useAct();
  const [token, setToken] = useState("");
  const [ttl, setTtl] = useState("24h");
  if (token) return <Ready who={who} token={token} />;
  return (
    <form class="form" onSubmit={async (e) => {
      e.preventDefault();
      const r = await act.run(() => confirmed(() => call<{ token: string }>(who.person ? "people.invite" : "invites.create", { name: who.name, ttl })), () => "");
      if (r) setToken(r.token);
    }}>
      <p class="muted">{who.person ? `You get a code to scan and a link to send. With either, ${who.display} sets up the OpsDesk app without typing anything.` : `You get a code to scan and a link to send. Either sets up ${who.display} once.`} One that you made before stops working.</p>
      <ReachLine name={who.name} person={who.person} />
      <Said act={act} />
      <label class="field">
        <span>It works for</span>
        <select value={ttl} onChange={(e) => setTtl(e.currentTarget.value)}>
          <option value="1h">1 hour</option>
          <option value="24h">24 hours</option>
          <option value="3d">3 days</option>
          <option value="7d">7 days</option>
        </select>
      </label>
      <div class="btn-row"><button class="btn" disabled={act.busy}>{act.busy ? "Making…" : who.person ? "Make the invitation" : "Make the link"}</button></div>
    </form>
  );
}

export const openInvite = (who: Who) => void ask<void>(who.person ? `Invite ${who.display}` : `Link for ${who.display}`, () => <Invite who={who} />);
