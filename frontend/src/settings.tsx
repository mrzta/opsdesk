// The settings, in sections that each have a link of their own: #settings/mail.
import type { VNode } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { CopyButton, Said, Switch, useAct, type Act } from "./act";
import { call, lockedBackup, read, currentSession, save } from "./api";
import { confirmed } from "./confirm-you";
import { day, moment, readHost, useRead } from "./data";
import { Mail } from "./mail";
import { ask } from "./modal";
import { AdBlocking, Names } from "./names";
import { Section, Waiting } from "./parts";
import { Moved, Restore } from "./restore";
import { linkTo, type Route } from "./route";
import { AddPasskeyWindow, ChangePasswordForm, Disable2faWindow, NewRecoveryCodesWindow, RemovePasskeyWindow, SignOutWindow, WebOffWindow } from "./signin-windows";

const SECTIONS = {
  server: ["VPN server", Server],
  access: ["Access", Network],
  names: ["Names", Names],
  ads: ["Ad blocking", AdBlocking],
  mail: ["Mail", Mail],
  signin: ["Sign-in", SigningIn],
  web: ["Web interface", WebInterface],
  backup: ["Backup", Backup],
  about: ["About", About],
} as const;
type SectionName = keyof typeof SECTIONS;
export const sectionOf = (item: string) => (item in SECTIONS ? item : "server") as SectionName;

export function Settings({ at }: { at: Route }) {
  const now = sectionOf(at.item);
  const list = useRef<HTMLElement>(null);
  const Shown = SECTIONS[now][1];
  useEffect(() => list.current?.querySelector("[aria-current]")?.scrollIntoView({ block: "nearest", inline: "center" }), [now]); // on a phone the list is wider than the page
  return (
    <>
      <header class="head"><h1>Settings</h1></header>
      <div class="settings">
        <nav class="sections" aria-label="Settings" ref={list}>
          {(Object.keys(SECTIONS) as SectionName[]).map((x) => <a key={x} href={linkTo("settings", x)} aria-current={x === now ? "page" : undefined}>{SECTIONS[x][0]}</a>)}
        </nav>
        <div class="section-body"><Shown key={now} /></div>
      </div>
    </>
  );
}

type ServerInfo = { settings: { host: string; port: string; mtu: string; keepalive: string; client_allowed_ips: string } };

function Server() {
  const { data, error, again } = useRead(() => read<ServerInfo>("server.settings"));
  const act = useAct(again);
  const [v, setV] = useState<{ host: string; port: string } | null>(null);
  const s = data?.settings;
  const now = v ?? { host: s?.host ?? "", port: s?.port ?? "" };
  async function save(e: Event) {
    e.preventDefault();
    const r = await act.run(
      () => call<{ port_note: string; warnings: string[] }>("server.settings_save", { host: now.host, port: now.port, mtu: s!.mtu, keepalive: s!.keepalive, client_allowed_ips: s!.client_allowed_ips }),
      (x) => ["Saved. Set up every device again once, with its new code or file.", x.port_note, ...x.warnings].filter(Boolean).join(" "),
    );
    if (r) setV(null);
  }
  return (
    <Section title="VPN server" lead="Where devices find this server on the internet.">
      {error && <p class="error" role="alert">{error}</p>}
      <Said act={act} />
      {!s && !error && <div class="card"><Waiting rows={1} /></div>}
      {s && (
        <form class="card pad form" onSubmit={save}>
          <div class="pair">
            <label class="field"><span>Address</span><input required value={now.host} onInput={(e) => setV({ ...now, host: e.currentTarget.value })} /></label>
            <label class="field"><span>UDP port</span><input required inputMode="numeric" value={now.port} onInput={(e) => setV({ ...now, port: e.currentTarget.value })} /></label>
          </div>
          {v && <p class="warn">Devices can lose the VPN until you set them up again with their new code or file. That goes for the one you are using too.</p>}
          {v && <div class="btn-row"><button class="btn" disabled={act.busy}>{act.busy ? "Saving…" : "Save"}</button><button type="button" class="btn secondary" onClick={() => setV(null)}>Cancel</button></div>}
        </form>
      )}
    </Section>
  );
}

type Net = { lan: { available: boolean; lan_access: boolean; subnet: string; client_to_client: boolean; c2c_source: string; split_clients: { name: string; has_lan: boolean }[] } };

function Network() {
  const { data: lan, error, again } = useRead(() => read<{ network: Net }>("network.summary").then((r) => r.network.lan));
  const act = useAct(again);
  const apply = (change: { lan_access?: boolean; client_to_client?: boolean }) =>
    act.run(() => call("network.apply", {
      lan_access: lan!.lan_access,
      client_to_client: lan!.client_to_client,
      lan_subnet: lan!.subnet,
      split_clients: lan!.split_clients.filter((c) => c.has_lan).map((c) => c.name),
      ...change,
    }));
  const byHand = lan?.c2c_source === "wg0.conf";
  return (
    <Section title="Access" lead="What devices reach besides the internet. What you set for one device or one person goes before this.">
      {error && <p class="error" role="alert">{error}</p>}
      <Said act={act} />
      {!lan && !error && <div class="card"><Waiting rows={2} /></div>}
      {lan && (
        <div class="card">
          <div class="line">
            <span><strong>All devices reach each other</strong><small>{byHand ? "Set by hand in the WireGuard file of the server." : lan.client_to_client ? "Also the devices of different people." : "Off: a device only reaches the other devices of its owner."}</small></span>
            <Switch on={lan.client_to_client} label="All devices reach each other" busy={act.busy || byHand} onChange={(on) => void apply({ client_to_client: on })} />
          </div>
          {lan.available && (
            <div class="line">
              <span><strong>Devices reach the server's network</strong><small>{lan.subnet ? `What is on ${lan.subnet}, like a printer or a disk.` : "What is on the same network as this server, like a printer or a disk."}</small></span>
              <Switch on={lan.lan_access} label="Devices reach the server's network" busy={act.busy} onChange={(on) => void apply({ lan_access: on })} />
            </div>
          )}
        </div>
      )}
    </Section>
  );
}

type View = {
  totp_enabled: boolean;
  recovery_left: number;
  sessions: { browser: string; ip: string; seen: number; current: boolean; created: number }[];
  passkeys: { id: string; name: string; created: number }[];
  passkeys_why: string;
  passkeys_at: string;
};

function SigningIn() {
  const { data, error, again } = useRead(() => read<View>("security.view"));
  const act = useAct(again);
  const open = (title: string, body: (close: () => void, lock: (on: boolean) => void, act: Act, d: View) => VNode) =>
    void ask<void>(title, (close, lock) => body(() => close(), lock, act, data!));
  const addPasskey = () => open("Add a passkey", (close, setLocked, a, d) => <AddPasskeyWindow act={a} close={close} setLocked={setLocked} totpEnabled={d.totp_enabled} />);
  const elsewhere = !!data?.passkeys_at && data.passkeys_at !== location.origin;
  return (
    <>
      <Section title="Sign-in" lead="Your own account, which controls this whole VPN.">
        {error && <p class="error" role="alert">{error}</p>}
        <Said act={act} />
        {!data && !error && <div class="card"><Waiting rows={4} /></div>}
        {data && (
          <div class="card">
            <div class="line">
              <span><strong>Password</strong></span>
              <button type="button" class="btn secondary" aria-label="Change the password" onClick={() => open("Change password", (_c, _l, _a, d) => <ChangePasswordForm totpEnabled={d.totp_enabled} />)}>Change</button>
            </div>
            <div class="line">
              <span><strong>Two-factor code</strong><small class={data.recovery_left <= 2 ? "warn" : ""}>{data.recovery_left} recovery codes left, for when your phone is gone.</small></span>
              <button type="button" class="btn secondary" onClick={() => open("New recovery codes", (close, setLocked, a) => <NewRecoveryCodesWindow act={a} close={close} setLocked={setLocked} />)}>New codes</button>
              <button type="button" class="btn secondary" onClick={() => open("Set up two-factor again?", (close, _l, a) => <Disable2faWindow act={a} close={close} />)}>Set up again</button>
            </div>
            <div class="line">
              <span><strong>Passkeys</strong><small>{data.passkeys_why || "Sign in with your fingerprint, face or PIN."}</small></span>
              {elsewhere ? <a href={data.passkeys_at}>Add one at {data.passkeys_at.replace("https://", "")}</a> : !data.passkeys_why && <button type="button" class="btn secondary" aria-label="Add a passkey" onClick={addPasskey}>Add</button>}
            </div>
            {data.passkeys.map((p) => (
              <div class="line sub" key={p.id}>
                <span>{p.name}<small>Added {day(p.created)}</small></span>
                <button type="button" class="btn secondary" aria-label={`Remove ${p.name}`} onClick={() => open("Remove passkey?", (close, _l, a, d) => <RemovePasskeyWindow act={a} close={close} id={p.id} totpEnabled={d.totp_enabled} />)}>Remove</button>
              </div>
            ))}
          </div>
        )}
        {data && (
          <>
            <h3>Signed-in browsers</h3>
            <div class="card">
              {data.sessions.map((s) => (
                <div class="line" key={s.created}><span><strong>{s.browser}</strong><small>{s.current ? "This browser" : `Last used ${moment(s.seen)}`}, from {s.ip}</small></span></div>
              ))}
              <div class="line"><span class="muted">Do you see one that is not yours?</span><button type="button" class="btn secondary" onClick={() => open("Sign out everywhere?", (close, _l, a) => <SignOutWindow act={a} close={close} />)}>Sign out all</button></div>
            </div>
          </>
        )}
      </Section>
      <Apps />
    </>
  );
}

type Token = { id: string; name: string; expires: number; last_used: number; device: string };

/** The Windows and Android apps signed in with a one-time code each have a token of their own. */
function Apps() {
  const { data, error, again } = useRead(() => read<{ tokens: Token[] }>("app_tokens.list"));
  const act = useAct(again);
  if (!data?.tokens.length && !error) return null;
  return (
    <section class="section">
      <h3>Connected apps</h3>
      {error && <p class="error" role="alert">{error}</p>}
      <Said act={act} />
      {data && <div class="card">{data.tokens.map((t) => (
        <div class="line" key={t.id}>
          <span><strong>{t.name}</strong><small>{t.last_used ? `Last used ${day(t.last_used)}` : "Never used"}, ends {day(t.expires)}</small></span>
          <button type="button" class="btn secondary" disabled={act.busy} aria-label={`Disconnect ${t.name}`} onClick={() => void act.run(() => call("app_tokens.revoke", { id: t.id }), () => `${t.name} is disconnected.`)}>Disconnect</button>
        </div>
      ))}</div>}
    </section>
  );
}

type Domain = { name: string; url: string; until: number; problem: string; busy: boolean; next: number };
type Web = { on: boolean; password_sign_in: boolean; needs_code: boolean; command: string; inside_only: boolean; vpn_address: string; domain: Domain };

/** Whether a browser gets these pages at all. The apps do not need them. */
function WebInterface() {
  const { data, error, again } = useRead(() => read<{ part: Web }>("web_interface.get").then((r) => r.part));
  const act = useAct(again);
  const lead = "This page in a browser. The apps work without it.";
  if (!data) return <Section title="Web interface" lead={lead}>{error ? <p class="error" role="alert">{error}</p> : <div class="card"><Waiting rows={3} /></div>}</Section>;
  if (!data.password_sign_in) return <Section title="Web interface" lead={lead}><p class="card pad">Signing in with a password is off on this server, so there is nothing to choose here.</p></Section>;
  const change = (on: boolean) => on
    ? void act.run(() => call("web_interface.set", { on }), () => "The web interface is on.")
    : void ask<void>("Turn off the web interface?", (close) => <WebOffWindow act={act} web={data} close={() => close()} />);
  const inside = (on: boolean) => void act.run(
    () => confirmed(() => call("web_interface.inside_only", { on })),
    () => on ? `This page now only opens from inside the VPN, at ${data.vpn_address}. Save that address.` : "This page opens from everywhere again.",
  );
  return (
    <Section title="Web interface" lead={lead}>
      <Said act={act} />
      <div class="card">
      <div class="line">
        <span><strong>Open OpsDesk in a browser</strong><small>{data.on ? "Off, browsers get no page at all. You turn it on again on the server." : "Off"}</small></span>
        <Switch on={data.on} label="Open OpsDesk in a browser" busy={act.busy} onChange={change} />
      </div>
      <div class="line">
        <span>
          <strong>Only from inside the VPN</strong>
          <small>{data.inside_only
            ? <>This page opens at {data.vpn_address} while the VPN is on. Without the VPN, this line on the server opens it again: <span class="mono">{data.command}</span></>
            : "Then nobody on the internet can open this page. The apps and invitations keep working."}</small>
        </span>
        <Switch on={data.inside_only} label="Only from inside the VPN" busy={act.busy} onChange={inside} />
      </div>
      <Certificate at={data.domain} act={act} again={again} />
      </div>
    </Section>
  );
}

/** The certificate that browsers trust, which the server gets for a name of its own. */
function Certificate({ at, act, again }: { at: Domain; act: Act; again: () => unknown }) {
  const waits = !!at.name && !at.problem && !at.url;
  useEffect(() => { // it comes within two minutes, or says what is wrong
    if (!at.busy && !waits) return;
    const t = setInterval(() => void again(), 3000);
    return () => clearInterval(t);
  }, [at.busy, waits]);
  if (!at.name) {
    if (currentSession()?.address) return null; // the owner's own proxy has one
    return (
      <div class="line">
        <span><strong>A certificate that browsers trust</strong><small>With a name for this server, like vpn.example.com, browsers stop warning about this page.</small></span>
        <button type="button" class="btn secondary" onClick={() => void ask<void>("A name for this server", (close) => <NameWindow close={() => close()} />)}>Show me how</button>
      </div>
    );
  }
  const retry = () => act.run(() => call("web_interface.certificate"), () => "The server asks Let's Encrypt again. That can take two minutes.").then(() => setTimeout(() => void again(), 1000));
  return (
    <div class="line">
      <span>
        <strong>{at.name}</strong>
        {at.url && <small>{at.url === location.origin ? "This page" : <a href={at.url}>{at.url}</a>} opens without a warning. {at.problem ? `The certificate ends on ${day(at.until)}.` : `The certificate is good until ${day(at.until)}, and is renewed long before.`}</small>}
        {at.busy || waits ? <small role="status">Getting the certificate from Let's Encrypt…</small> : at.problem && <small class="warn" role="alert">{at.problem}</small>}
      </span>
      {at.next > 0 && !at.busy && <button type="button" class="btn secondary" disabled={act.busy} onClick={() => void retry()}>Try again</button>}
    </div>
  );
}

const INSTALL = "curl -fsSL https://raw.githubusercontent.com/mrzta/opsdesk-vpn/main/docker/install.sh";
const NAME = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;

function NameWindow({ close }: { close: () => void }) {
  const { data: host } = useRead(readHost);
  const [own, setTyped] = useState<string | null>(null);
  const byName = !!host && /[a-z]$/i.test(host); // the devices know this server by a name already
  const typed = own ?? (byName ? host : "");
  const name = typed.trim().toLowerCase().replace(/^https:\/\//, "").replace(/[/.]*$/, "");
  const good = NAME.test(name);
  const line = `${INSTALL} | OPSDESK_VPN_DOMAIN=${name} sh`;
  return (
    <div class="flow">
      <p>Your server then gets a certificate from Let's Encrypt, free of charge, and renews it by itself. This page and your invitations open without a warning. The apps that are connected notice nothing.</p>
      <label class="field"><span>The name</span><input autocapitalize="off" autocomplete="off" spellcheck={false} placeholder="vpn.example.com" value={typed} onInput={(e) => setTyped(e.currentTarget.value)} /></label>
      {typed && !good && <p class="muted">Type a whole name, like vpn.example.com.</p>}
      <p><strong>1. Let the name lead to this server.</strong> At the company where you have the name, add an <strong>A record</strong> for it{host && !byName ? <> with <span class="mono">{host}</span></> : " with this server's address"}, if there is none yet. No proxy in between.</p>
      <p><strong>2. Open TCP port 443,</strong> from everywhere: at your hosting company under Firewall, or in your router at home.</p>
      <p><strong>3. Sign in to your server</strong> and run this line. The VPN stops for a few seconds.</p>
      {good ? <><p class="mono box">{line}</p><div class="btn-row"><CopyButton text={line} label="Copy the line" primary /></div></> : <p class="muted">The line comes here when you have typed the name.</p>}
      <p class="muted">The name becomes public, because every certificate is in a public list. You accept <a href="https://letsencrypt.org/repository/" target="_blank" rel="noreferrer">the terms of Let's Encrypt</a> with it.</p>
      <div class="btn-row"><button type="button" class="btn secondary" onClick={close}>Close</button></div>
    </div>
  );
}

type Check = { check: { error?: string; newer?: boolean; latest?: { version?: string } } };

function About() {
  const act = useAct();
  const check = () => act.run(() => call<Check>("updates.check"), ({ check: c }) => {
    if (c.error) throw new Error(c.error);
    return c.newer ? `Version ${c.latest?.version} is out. To update, sign in to your server and run the line again that installed it. It is on github.com/mrzta/opsdesk-vpn.` : "This is the newest version.";
  });
  return (
    <Section title="About">
      <Said act={act} />
      <div class="card">
        <div class="line">
          <span><strong>OpsDesk VPN {currentSession()?.app_version}</strong><small>The apps on your devices update themselves.</small></span>
          <button type="button" class="btn secondary" disabled={act.busy} onClick={() => void check()}>{act.busy ? "Checking…" : "Check for updates"}</button>
        </div>
        <div class="line">
          <span><strong>Open source</strong><small>Under the GNU Affero General Public License. <a href="https://github.com/mrzta/opsdesk-vpn" target="_blank" rel="noreferrer">See the source code</a></small></span>
        </div>
      </div>
    </Section>
  );
}

function Backup() {
  return (
    <Section title="Backup" lead="The devices with their keys, the people, the settings and your account, in one locked file. The accounts of Private Internet Access and of your mail are not in it.">
      <div class="card">
        <div class="line">
          <span><strong>Download a backup</strong><small>To keep, or to move to another server with every device.</small></span>
          <button type="button" class="btn secondary" onClick={() => void ask<void>("Download a backup", (close) => <BackupWindow close={() => close()} />)}>Download</button>
        </div>
        <div class="line">
          <span><strong>Restore a backup here</strong><small>It replaces everything that is on this server now.</small></span>
          <button type="button" class="btn secondary" onClick={() => void ask<void>("Restore a backup here", () => <RestoreHere />)}>Restore</button>
        </div>
      </div>
    </Section>
  );
}

function BackupWindow({ close }: { close: () => void }) {
  const act = useAct();
  const [password, setPassword] = useState("");
  const [done, setDone] = useState(false);
  const make = (e: Event) => {
    e.preventDefault();
    void act.run(() => confirmed(() => lockedBackup(password)), ({ blob, name }) => {
      save(blob, name);
      setDone(true);
      return "";
    });
  };
  if (done) return (
    <div class="flow">
      <p>The backup is with your downloads. Keep it apart from its password: together they are the keys of every device.</p>
      <div class="btn-row"><button type="button" class="btn" onClick={close}>Close</button></div>
    </div>
  );
  return (
    <form class="form" onSubmit={make}>
      <p class="muted">The file holds the keys of every device, so it is locked with a password. Write the password down: without it nobody can open the backup, not even you.</p>
      <Said act={act} />
      <label class="field"><span>Password for this backup</span><input type="text" class="mono" required minLength={10} autocomplete="off" autocapitalize="none" spellcheck={false} value={password} onInput={(e) => setPassword(e.currentTarget.value)} /><small>At least 10 characters</small></label>
      <div class="btn-row"><button class="btn" disabled={act.busy}>{act.busy ? "Making…" : "Download"}</button></div>
    </form>
  );
}

function RestoreHere() {
  const [moved, setMoved] = useState<string[] | null>(null);
  if (moved) return <Moved notes={moved} href="/login" />;
  return <Restore onMoved={setMoved} warn="The devices, the keys and the account that are on this server now are replaced. Devices that are connected to it stop working, this one too when it uses this VPN." />;
}
