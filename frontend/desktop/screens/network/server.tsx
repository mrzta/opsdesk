// The VPN server: what it is, restarting it, the settings every profile is made from, and moving it.
import { useState } from "preact/hooks";
import { call } from "../../../src/api";
import { ago } from "../../../src/format";
import type { NetVpn } from "../../../src/types";
import { openPage } from "../../nav";
import { toneClass } from "../../pieces";
import { Failed, sure, type Act } from "./parts";

type Settings = { host: string; port: string; subnet: string; subnet6?: string; mtu: string; keepalive: string; client_allowed_ips: string };
export type ServerInfo = { configured: boolean; settings: Settings; published_port: string; moving_to: string };

export async function restart(act: Act) {
  if (!(await sure("Restart WireGuard?", "Every connected device drops for a few seconds and reconnects by itself.", "Restart now"))) return;
  await act.run(() => call("server.restart", { ack: true }), () => "WireGuard restarted.");
}

export function ServerTab({ vpn, info, error, retry, act }: { vpn: NetVpn; info: ServerInfo | null; error: string; retry: () => void; act: Act }) {
  const [edit, setEdit] = useState(false);
  const saved = info?.configured ? info.settings : null;
  return (
    <div class="ph-form">
      <div class="nt-head">
        <h2 class="ph-section">WireGuard</h2>
        <span class={toneClass(vpn.state.tone)}>{vpn.state.label}</span>
        <button type="button" class="dk-btn nt-end" disabled={act.busy} onClick={() => void restart(act)}>Restart WireGuard</button>
        {saved && !edit && <button type="button" class="dk-btn" onClick={() => setEdit(true)}>Edit settings</button>}
      </div>
      {vpn.state.detail && <p class="dk-muted">{vpn.state.detail}</p>}
      {error && <Failed message={error} retry={retry} />}
      {!info && !error && <p class="dk-muted" role="status">Loading settings…</p>}
      {info && !info.configured && <p class="dk-muted">There is no VPN on this server yet.</p>}
      {saved && edit ? (
        <Edit saved={saved} published={info!.published_port} act={act} close={() => setEdit(false)} />
      ) : (
        <dl class="nt-facts">
          <dt>Interface</dt>
          <dd>{vpn.interface || "—"}</dd>
          <dt>Service</dt>
          <dd>{vpn.unit || "—"}</dd>
          {!!vpn.up_since && (
            <>
              <dt>Up for</dt>
              <dd>{ago(vpn.up_since).replace(" ago", "")}</dd>
            </>
          )}
          {saved && (
            <>
              <dt>Public address</dt>
              <dd>{saved.host}:{saved.port}</dd>
              <dt>VPN network</dt>
              <dd>{[saved.subnet, saved.subnet6].filter(Boolean).join(", ")}</dd>
              <dt>MTU</dt>
              <dd>{saved.mtu || "1420"}</dd>
              <dt>Keepalive</dt>
              <dd>{saved.keepalive ? `${saved.keepalive} seconds` : "off"}</dd>
              <dt>Full tunnel sends</dt>
              <dd>{saved.client_allowed_ips || "0.0.0.0/0, ::/0"}</dd>
              <dt>Connects to</dt>
              <dd>{vpn.defaults.split.endpoint}</dd>
              <dt>Sends through the VPN</dt>
              <dd>{vpn.defaults.split.allowed}</dd>
            </>
          )}
          <dt>DNS for new devices</dt>
          <dd>
            {vpn.defaults.dns.join(", ") || "none"} <button type="button" class="dk-link" onClick={() => openPage("/network/dns")}>change</button>
          </dd>
        </dl>
      )}
      {info && <Move now={info.moving_to} act={act} />}
    </div>
  );
}

function Edit({ saved, published, act, close }: { saved: Settings; published: string; act: Act; close: () => void }) {
  const [f, setF] = useState(saved);
  const affects = f.host !== saved.host || f.port !== saved.port || f.mtu !== saved.mtu || f.keepalive !== saved.keepalive;
  const field = (k: keyof Settings, label: string, hint: string, required = true) => (
    <label class="nt-field">
      <span>{label}</span>
      <input required={required} autoComplete="off" autoFocus={k === "host"} value={f[k]} onInput={(e) => setF({ ...f, [k]: e.currentTarget.value })} />
      <small>{hint}</small>
    </label>
  );
  return (
    <form
      class="nt-form"
      onKeyDown={(e) => e.key === "Escape" && close()}
      onSubmit={async (e) => {
        e.preventDefault();
        const r = await act.run(
          () => call<{ profiles_changed: string[] }>("server.settings_save", { host: f.host, port: f.port, mtu: f.mtu || "1420", keepalive: f.keepalive, client_allowed_ips: f.client_allowed_ips }),
          (x) => (x.profiles_changed.length ? `Saved. These devices need their new profile (scan or import it again): ${x.profiles_changed.join(", ")}.` : "Saved."),
        );
        if (r) close();
      }}
    >
      {field("host", "Public address", "The name or address devices connect to.")}
      {field("port", "UDP port", published ? "Then set VPN_PORT to the same port in .env, next to compose.yaml." : "Forward the same port on your router.")}
      {field("mtu", "MTU", "1420 suits almost every connection.", false)}
      {field("keepalive", "Keepalive (seconds)", "Keeps devices behind a router reachable. 25 is usual; empty is off.", false)}
      {field("client_allowed_ips", "Full tunnel sends", "Networks new full-tunnel devices send through the VPN.")}
      {affects && <p class="warn">Every device's profile changes too. Devices away from home stop connecting until they get their new profile.</p>}
      <div class="nt-head">
        <button type="submit" class="dk-btn primary" disabled={act.busy}>{act.busy ? "Saving…" : "Save"}</button>
        <button type="button" class="dk-btn" disabled={act.busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

/** Tells PCs with the app where the server goes, through the VPN that still runs. */
function Move({ now, act }: { now: string; act: Act }) {
  const [edit, setEdit] = useState(false);
  const [endpoint, setEndpoint] = useState("");
  const [key, setKey] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  async function send(to: string) {
    const r = await act.run(
      () => call<{ endpoint: string }>("server.announce_move", { endpoint: to, public_key: to ? key.trim() : "", password: to ? password : "", code: to ? code.trim() : "" }),
      (x) => (x.endpoint ? "PCs with the app that are connected pick this up within a minute or two." : "Taken back."),
    );
    if (r) (setEdit(false), setPassword(""), setCode(""));
  }
  return (
    <>
      <div class="nt-head">
        <h2 class="ph-section">Moving the server</h2>
        {!edit && <button type="button" class="dk-btn nt-end" onClick={() => (setEndpoint(now), setEdit(true))}>{now ? "Change" : "Announce a move"}</button>}
      </div>
      <p class="dk-muted">
        {now ? `PCs with the app try ${now} when the address they use now stops answering.` : "PCs with the app can learn the new address before you move. They keep the old one as a way back."}
      </p>
      {edit && (
        <form class="nt-form" onKeyDown={(e) => e.key === "Escape" && setEdit(false)} onSubmit={(e) => (e.preventDefault(), void send(endpoint.trim()))}>
          <label class="nt-field">
            <span>New address and port</span>
            <input required autoFocus autoComplete="off" placeholder="vpn.example.com:51820" value={endpoint} onInput={(e) => setEndpoint(e.currentTarget.value)} />
          </label>
          <label class="nt-field">
            <span>New server key</span>
            <input autoComplete="off" value={key} onInput={(e) => setKey(e.currentTarget.value)} />
            <small>Only when the server gets a new WireGuard key. Leave empty when you move the backup.</small>
          </label>
          <label class="nt-field">
            <span>Password</span>
            <input required type="password" autoComplete="current-password" value={password} onInput={(e) => setPassword(e.currentTarget.value)} />
          </label>
          <label class="nt-field">
            <span>Two-factor code</span>
            <input autoComplete="one-time-code" value={code} onInput={(e) => setCode(e.currentTarget.value)} />
            <small>Needed when two-factor sign-in is on.</small>
          </label>
          <div class="nt-head">
            <button type="submit" class="dk-btn primary" disabled={act.busy}>Tell the PCs</button>
            {now && <button type="button" class="dk-btn" disabled={act.busy} onClick={() => void send("")}>Take it back</button>}
            <button type="button" class="dk-btn" disabled={act.busy} onClick={() => setEdit(false)}>Cancel</button>
          </div>
        </form>
      )}
    </>
  );
}
