// The settings window: the VPN server, signing in, the apps that may connect, and OpsDesk itself.
import type { VNode } from "preact";
import { useEffect, useState } from "preact/hooks";
import { Said, Switch, useAct, type Act } from "./act";
import { call, fetchRaw, read, currentSession } from "./api";
import { confirmed } from "./confirm-you";
import { day } from "./data";
import { failText } from "./crash";
import { ask } from "./modal";
import { Moved, Restore } from "./restore";
import { AddPasskeyWindow, ChangePasswordForm, Disable2faWindow, NewRecoveryCodesWindow, RemovePasskeyWindow, SignOutWindow, WebOffWindow } from "./signin-windows";

/** Read once, and again after a change. */
function useRead<T>(load: () => Promise<T>) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState("");
  const again = () => load().then((r) => (setData(r), setError("")), (e) => setError(failText(e)));
  useEffect(() => void again(), []);
  return { data, error, again };
}

export function Settings() {
  return (
    <div class="settings">
      <Server />
      <Network />
      <OwnNames />
      <SigningIn />
      <Apps />
      <WebInterface />
      <About />
    </div>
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
      (x) => ["Saved. Devices need their new file or QR code once.", x.port_note, ...x.warnings].filter(Boolean).join(" "),
    );
    if (r) setV(null);
  }
  return (
    <section>
      <h3>VPN server</h3>
      {error && <p class="error" role="alert">{error}</p>}
      <Said act={act} />
      {s && (
        <form class="form" onSubmit={save}>
          <div class="pair">
            <label class="field"><span>Address devices connect to</span><input required value={now.host} onInput={(e) => setV({ ...now, host: e.currentTarget.value })} /></label>
            <label class="field"><span>UDP port</span><input required inputMode="numeric" value={now.port} onInput={(e) => setV({ ...now, port: e.currentTarget.value })} /></label>
          </div>
          {v && <p class="warn">Devices may lose the VPN until they have their new file or QR code, the one you are using too.</p>}
          {v && <div class="btn-row"><button class="btn" disabled={act.busy}>{act.busy ? "Saving…" : "Save"}</button><button type="button" class="btn secondary" onClick={() => setV(null)}>Cancel</button></div>}
        </form>
      )}
    </section>
  );
}

type Net = {
  dns: { state: { label: string }; service: { installed: boolean }; blocking: { enabled: boolean; nightly: boolean; lists: string[]; presets: { url: string }[]; queries_today: number; blocked_pct_today: number } };
  lan: { available: boolean; lan_access: boolean; subnet: string; client_to_client: boolean; c2c_source: string; split_clients: { name: string; has_lan: boolean }[] };
};

function Network() {
  const { data, error, again } = useRead(() => read<{ network: Net }>("network.summary").then((r) => r.network));
  const act = useAct(again);
  const lan = data?.lan;
  const dns = data?.dns;
  const apply = (change: { lan_access?: boolean; client_to_client?: boolean }) =>
    act.run(() => call("network.apply", {
      lan_access: lan!.lan_access,
      client_to_client: lan!.client_to_client,
      lan_subnet: lan!.subnet,
      split_clients: lan!.split_clients.filter((c) => c.has_lan).map((c) => c.name),
      ...change,
    }));
  return (
    <section>
      <h3>Network</h3>
      {error && <p class="error" role="alert">{error}</p>}
      <Said act={act} />
      {lan?.available && (
        <div class="line">
          <span><strong>Reach the server's home network</strong><small>{lan.subnet || "The network this server is on"}</small></span>
          <Switch on={lan.lan_access} label="Reach the server's home network" busy={act.busy} onChange={(on) => void apply({ lan_access: on })} />
        </div>
      )}
      {lan && (
        <div class="line">
          <span><strong>All devices reach each other</strong><small>{lan.c2c_source === "wg0.conf" ? "Set by hand in the server's WireGuard file" : lan.client_to_client ? "Also those of different people" : "Only the devices of the same person do"}</small></span>
          <Switch on={lan.client_to_client} label="All devices reach each other" busy={act.busy || lan.c2c_source === "wg0.conf"} onChange={(on) => void apply({ client_to_client: on })} />
        </div>
      )}
      {dns?.service.installed && (
        <div class="line">
          <span>
            <strong>Block ads</strong>
            <small>{dns.blocking.enabled ? `${dns.blocking.queries_today.toLocaleString()} lookups today, ${dns.blocking.blocked_pct_today}% blocked` : dns.state.label}</small>
          </span>
          <Switch on={dns.blocking.enabled} label="Block ads" busy={act.busy} onChange={(on) => void act.run(() => call("dns.server_save", {
            part: "blocking", blocking: on, nightly: on || dns.blocking.nightly,
            lists: dns.blocking.lists.length ? dns.blocking.lists : dns.blocking.presets.slice(0, 1).map((p) => p.url),
          }))} />
        </div>
      )}
    </section>
  );
}

type Names = { names: { name: string; address: string }[]; ending: string };

/** Names for what has no app: a printer or a disk in a network that a PC shares. */
function OwnNames() {
  const { data, error, again } = useRead(() => read<Names>("names.list"));
  const act = useAct(again);
  const [name, setName] = useState("");
  const [address, setAddress] = useState("");
  const add = async (e: Event) => {
    e.preventDefault();
    if (await act.run(() => call("names.set", { name, address }))) {
      setName("");
      setAddress("");
    }
  };
  return (
    <section>
      <h3>Names</h3>
      <p class="muted">Every device has a name that your other devices can use, like <span class="mono">lenovo.internal</span>: see it under People &amp; Devices. Here you give one to things without the app, like a printer in a network that a PC shares.</p>
      {error && <p class="error" role="alert">{error}</p>}
      <Said act={act} />
      {data?.names.map((n) => (
        <div class="line" key={n.name}>
          <span><strong class="mono">{n.name}.{data.ending}</strong><small class="mono">{n.address}</small></span>
          <button type="button" class="btn secondary" disabled={act.busy} aria-label={`Remove ${n.name}`} onClick={() => void act.run(() => call("names.remove", { name: n.name }))}>Remove</button>
        </div>
      ))}
      <form class="form" onSubmit={(e) => void add(e)}>
        <div class="pair">
          <label class="field"><span>Name</span><input required maxLength={63} placeholder="printer" autocapitalize="off" spellcheck={false} value={name} onInput={(e) => setName(e.currentTarget.value)} /></label>
          <label class="field"><span>Address</span><input required placeholder="192.168.1.20" inputMode="decimal" value={address} onInput={(e) => setAddress(e.currentTarget.value)} /></label>
        </div>
        <div class="btn-row"><button class="btn" disabled={act.busy || !name || !address}>{act.busy ? "Saving…" : "Add name"}</button></div>
      </form>
    </section>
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
    <section>
      <h3>Signing in</h3>
      {error && <p class="error" role="alert">{error}</p>}
      <Said act={act} />
      {data && (
        <>
          <div class="line">
            <span><strong>Password</strong></span>
            <button type="button" class="btn secondary" onClick={() => open("Change password", (_c, _l, _a, d) => <ChangePasswordForm totpEnabled={d.totp_enabled} />)}>Change</button>
          </div>
          <div class="line">
            <span><strong>Two-factor code</strong><small class={data.recovery_left <= 2 ? "warn" : ""}>{data.recovery_left} recovery codes left</small></span>
            <button type="button" class="btn secondary" onClick={() => open("New recovery codes", (close, setLocked, a) => <NewRecoveryCodesWindow act={a} close={close} setLocked={setLocked} />)}>New codes</button>
            <button type="button" class="btn secondary" onClick={() => open("Set up two-factor again?", (close, _l, a) => <Disable2faWindow act={a} close={close} />)}>Set up again</button>
          </div>
          <div class="line">
            <span><strong>Passkeys</strong><small>{data.passkeys_why || (data.passkeys.length ? "" : "Sign in with your fingerprint, face or PIN")}</small></span>
            {elsewhere ? <a href={data.passkeys_at}>Add one at {data.passkeys_at.replace("https://", "")}</a> : !data.passkeys_why && <button type="button" class="btn secondary" onClick={addPasskey}>Add</button>}
          </div>
          {data.passkeys.map((p) => (
            <div class="line sub" key={p.id}>
              <span>{p.name}<small>Added {day(p.created)}</small></span>
              <button type="button" class="btn secondary" aria-label={`Remove ${p.name}`} onClick={() => open("Remove passkey?", (close, _l, a, d) => <RemovePasskeyWindow act={a} close={close} id={p.id} totpEnabled={d.totp_enabled} />)}>Remove</button>
            </div>
          ))}
          <div class="line">
            <span><strong>Signed-in browsers</strong>{data.sessions.map((s) => <small key={s.created}>{s.browser}{s.current ? " (this one)" : `, last ${new Date(s.seen * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}`}, from {s.ip}</small>)}</span>
            <button type="button" class="btn secondary" onClick={() => open("Sign out everywhere?", (close, _l, a) => <SignOutWindow act={a} close={close} />)}>Sign out all</button>
          </div>
        </>
      )}
    </section>
  );
}

type Token = { id: string; name: string; expires: number; last_used: number; device: string };

/** The Windows and Android apps signed in with a one-time code each have a token of their own. */
function Apps() {
  const { data, error, again } = useRead(() => read<{ tokens: Token[] }>("app_tokens.list"));
  const act = useAct(again);
  if (!data?.tokens.length && !error) return null;
  return (
    <section>
      <h3>Connected apps</h3>
      {error && <p class="error" role="alert">{error}</p>}
      <Said act={act} />
      {data?.tokens.map((t) => (
        <div class="line" key={t.id}>
          <span><strong>{t.name}</strong><small>{t.last_used ? `Last used ${day(t.last_used)}` : "Never used"} · ends {day(t.expires)}</small></span>
          <button type="button" class="btn secondary" disabled={act.busy} aria-label={`Disconnect ${t.name}`} onClick={() => void act.run(() => call("app_tokens.revoke", { id: t.id }), () => `${t.name} is disconnected.`)}>Disconnect</button>
        </div>
      ))}
    </section>
  );
}

type Web = { on: boolean; password_sign_in: boolean; needs_code: boolean; command: string };

/** Whether a browser gets these pages at all. The apps do not need them. */
function WebInterface() {
  // A server from before this setting has no such row.
  const { data, again } = useRead(() => read<{ part: Web }>("web_interface.get").then((r) => r.part));
  const act = useAct(again);
  if (!data?.password_sign_in) return null;
  const change = (on: boolean) => on
    ? void act.run(() => call("web_interface.set", { on }), () => "The web interface is on.")
    : void ask<void>("Turn off the web interface?", (close) => <WebOffWindow act={act} web={data} close={() => close()} />);
  return (
    <section>
      <h3>Web interface</h3>
      <Said act={act} />
      <div class="line">
        <span><strong>Open OpsDesk in a browser</strong><small>{data.on ? "The Windows and Android apps work without it" : "Off"}</small></span>
        <Switch on={data.on} label="Open OpsDesk in a browser" busy={act.busy} onChange={change} />
      </div>
    </section>
  );
}

type Check = { check: { error?: string; newer?: boolean; latest?: { version?: string } } };

function About() {
  const act = useAct();
  const check = () => act.run(() => call<Check>("updates.check"), ({ check: c }) => {
    if (c.error) throw new Error(c.error);
    return c.newer ? `Version ${c.latest?.version} is out. Sign in to your server and run the same line again that installed it. It is on github.com/mrzta/opsdesk.` : "This is the newest version.";
  });
  const backup = () => act.run(
    () => confirmed(() => fetchRaw("/api/v1/files/backup", {}, async (r) => ({ blob: await r.blob(), name: /filename="?([^";]+)/.exec(r.headers.get("Content-Disposition") ?? "")?.[1] ?? "opsdesk-backup.tar.gz" }))),
    ({ blob, name }) => {
      const url = URL.createObjectURL(blob);
      const a = Object.assign(document.createElement("a"), { href: url, download: name });
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 60_000);
      return "Keep this file private: it holds the keys of every device.";
    },
  );
  return (
    <section>
      <h3>OpsDesk</h3>
      <Said act={act} />
      <div class="line">
        <span><strong>Version {currentSession()?.app_version}</strong></span>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={() => void check()}>Check for updates</button>
      </div>
      <div class="line">
        <span><strong>Backup of the VPN</strong><small>To move to another server with every device</small></span>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={() => void backup()}>Download</button>
      </div>
      <div class="line">
        <span><strong>Restore a backup here</strong><small>This server takes the place of the one in the backup</small></span>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={() => void ask<void>("Restore a backup here", () => <RestoreHere />)}>Restore…</button>
      </div>
    </section>
  );
}

function RestoreHere() {
  const [moved, setMoved] = useState<string[] | null>(null);
  if (moved) return <Moved notes={moved} href="/login" />;
  return <Restore onMoved={setMoved} warn="The devices, the keys and the account that are on this server now are replaced. Devices that are connected to it stop working, this one too when it uses this VPN." />;
}
