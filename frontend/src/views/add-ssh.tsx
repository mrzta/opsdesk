// Add a server OpsDesk reaches over SSH at a VPN address, by hand: read its host key, confirm it,
// then give OpsDesk access once with a key found on this server, a pasted key, or commands.
import { useState } from "preact/hooks";
import { call } from "../api";
import { navigate } from "../router";
import { failText, copyText } from "../crash";
import "../../desktop/screens/devices/phone-machines.css";

type Check = {
  check: { address: string; port: number; ssh_user: string; is_peer: boolean; key: { type: string; fingerprint: string } };
  install_cmd: string;
  sought_keys: { path: string; fingerprint: string; usable: boolean; reason: string }[];
  warnings: string[];
};

const msg = (e: unknown) => (failText(e));

export function AddSsh() {
  const [f, setF] = useState({ address: "", name: "", ssh_user: "root", ssh_port: "22" });
  const [c, setC] = useState<Check | null>(null);
  const [match, setMatch] = useState(false);
  const [how, setHow] = useState("");
  const [pem, setPem] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [copied, setCopied] = useState(false);
  const field = (k: keyof typeof f, label: string, hint = "", required = true) => (
    <label class="field">
      <span>{label}</span>
      <input id={`ssh-${k}`} required={required} autoComplete="off" autocapitalize="off" spellcheck={false} value={f[k]} onInput={(e) => setF({ ...f, [k]: e.currentTarget.value })} />
      {hint && <span class="sub">{hint}</span>}
    </label>
  );
  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setErr("");
    try {
      await fn();
    } catch (e) {
      setErr(msg(e));
    } finally {
      setBusy(false);
    }
  }
  if (!c)
    return (
      <form class="card flow" onSubmit={(e) => (e.preventDefault(), void run(async () => {
        const r = await call<Check>("patching.enrol_check", { address: f.address.trim(), ssh_user: f.ssh_user, ssh_port: f.ssh_port });
        const key = r.sought_keys.find((k) => k.usable);
        setHow(key ? `path:${key.path}` : "paste");
        setC(r);
      }))}>
        <p>For a Debian or Ubuntu server that already has a VPN address.</p>
        {field("address", "VPN address")}
        {field("name", "Name", "Shown in OpsDesk; empty uses its host name.", false)}
        {field("ssh_user", "SSH user")}
        {field("ssh_port", "SSH port")}
        {err && <p class="error" role="alert">{err}</p>}
        <div><button class="btn" type="submit" disabled={busy}>{busy ? "Checking…" : "Check the server"}</button></div>
      </form>
    );
  return (
    <form class="card flow" onSubmit={(e) => (e.preventDefault(), void run(async () => {
      await call("patching.enrol", {
        address: c.check.address, name: f.name.trim(), ssh_user: c.check.ssh_user, ssh_port: String(c.check.port || 22), fingerprint: c.check.key.fingerprint,
        ack_fingerprint: match, bootstrap_key: how.startsWith("path:") ? how : "", bootstrap_pem: how === "paste" ? pem : "", ack_key: how === "commands",
      });
      navigate("/devices");
    }))}>
      <h2>{c.check.ssh_user}@{c.check.address}</h2>
      {c.warnings.map((w) => <p class="error">{w}</p>)}
      {!c.check.is_peer && <p class="error">This address isn't one of your VPN devices. Use "Linux server" to join it first.</p>}
      <p>Its {c.check.key.type} fingerprint:</p>
      <code class="cmd">{c.check.key.fingerprint}</code>
      <p class="sub">On the server, run <code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code> and compare. OpsDesk remembers this key and refuses any other.</p>
      <label class="check"><input id="ssh-match" type="checkbox" required checked={match} onChange={(e) => setMatch(e.currentTarget.checked)} /> They match exactly</label>
      <label class="field">
        <span>How OpsDesk gets access</span>
        <select id="ssh-how" value={how} onChange={(e) => setHow(e.currentTarget.value)}>
          {c.sought_keys.map((k) => <option value={`path:${k.path}`} disabled={!k.usable}>{k.path}{k.usable ? "" : ` (${k.reason})`}</option>)}
          <option value="paste">Paste a private key</option>
          {c.install_cmd && <option value="commands">Run a command on the server</option>}
        </select>
      </label>
      {how === "paste" && (
        <label class="field">
          <span>Private key for this server</span>
          <textarea id="ssh-pem" required rows={5} spellcheck={false} autocapitalize="off" autoComplete="off" value={pem} onInput={(e) => setPem(e.currentTarget.value)} />
          <span class="sub">Used once to add OpsDesk's own key, then deleted. It must not have a passphrase.</span>
        </label>
      )}
      {how === "commands" && (
        <>
          <code class="cmd">{c.install_cmd}</code>
          <div>
            <button type="button" class="btn secondary" onClick={() => copyText(c.install_cmd).then((ok) => ok && setCopied(true))}>{copied ? "Copied" : "Copy command"}</button>
          </div>
          <p class="sub">Run this on the server, signed in as {c.check.ssh_user}, then continue.</p>
        </>
      )}
      {err && <p class="error" role="alert">{err}</p>}
      <div class="btn-row">
        <button class="btn" type="submit" disabled={busy || !match}>{busy ? "Adding…" : "Add the server"}</button>
        <button class="btn secondary" type="button" disabled={busy} onClick={() => (setC(null), setMatch(false), setPem(""))}>Start over</button>
      </div>
    </form>
  );
}
