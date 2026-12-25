import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { ago } from "../../format";
import { useNetwork, useTick } from "../../store";
import { Confirm, op, Pill, Status, useAction } from "./common";
import { Skeleton } from "../../ui";
import { failText } from "../../crash";

type Settings = { host: string; port: string; subnet: string; subnet6: string; mtu: string; keepalive: string; client_allowed_ips: string; interface: string };

/** What every device's profile is made from. Saving changes the running server and all profiles. */
function ServerSettings({ split, dns }: { split: { endpoint: string; allowed: string }; dns: string }) {
  const act = useAction();
  const [saved, setSaved] = useState<Settings | null>(null);
  const [published, setPublished] = useState("");
  const [f, setF] = useState<Settings | null>(null);
  const [edit, setEdit] = useState(false);
  const [err, setErr] = useState("");
  const load = () => read<{ settings: Settings; published_port: string }>("server.settings").then((r) => (setSaved(r.settings), setF(r.settings), setPublished(r.published_port)), (e) => setErr(failText(e)));
  useEffect(() => void load(), []);
  if (err) return <section><h2 class="ph-section">Server settings</h2><p class="error" role="alert">{err}</p></section>;
  if (!saved || !f) return <section><h2 class="ph-section">Server settings</h2><Skeleton /></section>;
  const field = (k: keyof Settings, label: string, hint: string, required = true) => (
    <label class="field" for={`vs-${k}`}>
      <span>{label}</span>
      <input id={`vs-${k}`} required={required} autoComplete="off" value={f[k]} onInput={(e) => setF({ ...f, [k]: e.currentTarget.value })} />
      <span class="sub">{hint}</span>
    </label>
  );
  const affects = f.host !== saved.host || f.port !== saved.port || f.mtu !== saved.mtu || f.keepalive !== saved.keepalive;
  async function save(e: Event) {
    e.preventDefault();
    const r = await act.run(
      () => op<{ profiles_changed: string[] }>("server.settings_save", { host: f!.host, port: f!.port, mtu: f!.mtu || "1420", keepalive: f!.keepalive, client_allowed_ips: f!.client_allowed_ips }),
      (x) => (x.profiles_changed.length ? `Saved. These devices need their new profile (scan or import it again): ${x.profiles_changed.join(", ")}.` : "Saved."),
    );
    if (r) {
      setEdit(false);
      await load();
    }
  }
  return (
    <section aria-labelledby="vpn-settings">
      <div class="section-head">
        <h2 class="ph-section" id="vpn-settings">Server settings</h2>
        {!edit && <button type="button" class="btn secondary" onClick={() => setEdit(true)}>Edit</button>}
      </div>
      {published && published !== saved.port && (
        <p class="notice">
          Docker passes on UDP port {published}, but the VPN uses {saved.port}. Set <code>VPN_PORT={saved.port}</code> in the .env file next to compose.yaml, then run <code>docker compose up -d</code>.
        </p>
      )}
      {!edit ? (
        <dl>
          <dt>Public address</dt><dd class="mono">{saved.host}:{saved.port}</dd>
          <dt>VPN network</dt><dd class="mono">{[saved.subnet, saved.subnet6].filter(Boolean).join(", ")}</dd>
          <dt>MTU</dt><dd>{saved.mtu || "1420"}</dd>
          <dt>Keepalive</dt><dd>{saved.keepalive ? `${saved.keepalive} seconds` : "off"}</dd>
          <dt>Full tunnel sends</dt><dd class="mono">{saved.client_allowed_ips || "0.0.0.0/0, ::/0"}</dd>
          <dt>Connects to</dt><dd class="mono">{split.endpoint}</dd>
          <dt>Sends through the VPN</dt><dd class="mono">{split.allowed}</dd>
          <dt>DNS</dt><dd><span class="mono">{dns || "none"}</span> (<a href="/app/network/dns">change</a>)</dd>
        </dl>
      ) : (
        <form class="flow" onSubmit={save}>
          <div class="form-grid">
            {field("host", "Public address", "The name or address devices connect to.")}
            {field("port", "UDP port", published ? "Then set VPN_PORT to the same port in .env, next to compose.yaml." : "Forward the same port on your router.")}
            {field("mtu", "MTU", "1420 suits almost every connection.", false)}
            {field("keepalive", "Keepalive (seconds)", "Keeps devices behind a router reachable. 25 is usual; empty is off.", false)}
            {field("client_allowed_ips", "Full tunnel sends", "Networks new full-tunnel devices send through the VPN.")}
          </div>
          {affects && <p class="notice">Every device's profile changes too. Devices away from home stop connecting until they get their new profile.</p>}
          <div class="btn-row">
            <button class="btn" type="submit" disabled={act.busy}>{act.busy ? "Saving…" : "Save"}</button>
            <button class="btn secondary" type="button" disabled={act.busy} onClick={() => (setF(saved), setEdit(false))}>Cancel</button>
          </div>
        </form>
      )}
      <Status error={act.error} note={act.note} />
    </section>
  );
}

/** Tells PCs with the app where the server goes, through the VPN that still runs. */
function ServerMove() {
  const act = useAction();
  const [saved, setSaved] = useState<string | null>(null); // null until read
  const [loadError, setLoadError] = useState("");
  const [endpoint, setEndpoint] = useState("");
  const [key, setKey] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [edit, setEdit] = useState(false);
  const load = () => {
    setLoadError("");
    read<{ moving_to: string }>("server.settings").then((r) => (setSaved(r.moving_to), setEndpoint(r.moving_to)), (e) => setLoadError(failText(e)));
  };
  useEffect(load, []);
  async function send(to: string) {
    const r = await act.run(
      () => op<{ endpoint: string }>("server.announce_move", { endpoint: to, public_key: to ? key.trim() : "", password: to ? password : "", code: to ? code.trim() : "" }),
      (x) => (x.endpoint ? "PCs with the app that are connected pick this up within a minute or two." : "Taken back."),
    );
    if (r) {
      setSaved(r.endpoint);
      setEndpoint(r.endpoint);
      setEdit(false);
      setPassword("");
      setCode("");
    }
  }
  return (
    <section aria-labelledby="vpn-move">
      <div class="section-head">
        <h2 class="ph-section" id="vpn-move">Moving the server</h2>
        {!edit && saved !== null && <button type="button" class="btn secondary" onClick={() => setEdit(true)}>{saved ? "Change" : "Announce a move"}</button>}
      </div>
      {loadError ? (
        <p class="error" role="alert">
          Could not read whether a move is announced: {loadError} <button type="button" class="btn-link" onClick={load}>Try again</button>
        </p>
      ) : saved === null ? (
        <Skeleton />
      ) : (
        <p class="muted">
          {saved ? <>PCs with the app try <span class="mono">{saved}</span> when the address they use now stops answering.</> : "PCs with the app can learn the new address before you move. They keep the old one as a way back."}
        </p>
      )}
      {edit && (
        <form class="flow" onSubmit={(e) => (e.preventDefault(), void send(endpoint.trim()))}>
          <div class="form-grid">
            <label class="field">
              <span>New address and port</span>
              <input required autoComplete="off" placeholder="vpn.example.com:51820" value={endpoint} onInput={(e) => setEndpoint(e.currentTarget.value)} />
            </label>
            <label class="field">
              <span>New server key</span>
              <input autoComplete="off" value={key} onInput={(e) => setKey(e.currentTarget.value)} />
              <span class="sub">Only when the server gets a new WireGuard key. Leave empty when you move the backup.</span>
            </label>
            <label class="field">
              <span>Password</span>
              <input required type="password" autoComplete="current-password" value={password} onInput={(e) => setPassword(e.currentTarget.value)} />
            </label>
            <label class="field">
              <span>Two-factor code</span>
              <input autoComplete="one-time-code" value={code} onInput={(e) => setCode(e.currentTarget.value)} />
              <span class="sub">Needed when two-factor sign-in is on.</span>
            </label>
          </div>
          <div class="btn-row">
            <button class="btn" type="submit" disabled={act.busy}>Tell the PCs</button>
            {saved && <button class="btn secondary" type="button" disabled={act.busy} onClick={() => void send("")}>Take it back</button>}
            <button class="btn secondary" type="button" disabled={act.busy} onClick={() => setEdit(false)}>Cancel</button>
          </div>
        </form>
      )}
      <Status error={act.error} note={act.note} />
    </section>
  );
}

export function VpnView() {
  const { network, error } = useNetwork();
  const act = useAction();
  useTick(15);
  const v = network?.vpn;
  return (
    <>
      {error && <p class="error" role="alert">{error}</p>}
      {!v && !error && <Skeleton />}
      {v && (
        <div class="ph-form">
          <section aria-labelledby="vpn-state">
            <div class="section-head">
              <h2 class="ph-section" id="vpn-state">WireGuard</h2>
              <Pill state={v.state} />
            </div>
            {v.state.detail && <p class="muted">{v.state.detail}</p>}
            <dl>
              <dt>Interface</dt>
              <dd class="mono">{v.interface}</dd>
              <dt>Service</dt>
              <dd class="mono">{v.unit}</dd>
              {!!v.up_since && <><dt>Up for</dt><dd>{ago(v.up_since).replace(" ago", "")}</dd></>}
            </dl>
            <div class="btn-row">
              <Confirm
                label="Restart WireGuard"
                title="Restart WireGuard?"
                confirmLabel="Restart now"
                busy={act.busy}
                secondary
                onConfirm={async () => {
                  await act.run(() => op("server.restart", { ack: true }), () => "WireGuard restarted.");
                }}
              >
                Every connected device drops for a few seconds and reconnects by itself.
              </Confirm>
            </div>
            <Status error={act.error} note={act.note} />
          </section>
          <ServerSettings split={v.defaults.split} dns={v.defaults.dns.join(", ")} />
          <ServerMove />
        </div>
      )}
    </>
  );
}
