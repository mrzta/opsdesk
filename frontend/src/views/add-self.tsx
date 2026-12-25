// Add the server OpsDesk runs on: one command pasted there as root, then compare the host key.
// The address and name are known already, so nothing is asked.
import { useEffect, useState } from "preact/hooks";
import { call } from "../api";
import { navigate } from "../router";
import { failText, copyText } from "../crash";
import "../../desktop/screens/devices/phone-machines.css";

type Setup = { address: string; name: string; command: string };
type Check = {
  check: { address: string; port: number; key: { type: string; fingerprint: string } };
  warnings: string[];
};

const msg = (e: unknown) => (failText(e));

export function AddSelf() {
  const [setup, setSetup] = useState<Setup | null>(null);
  const [checked, setChecked] = useState<Check | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    call<Setup>("patching.self_start").then(setSetup, (e) => setErr(msg(e)));
  }, []);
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
  if (!setup) return err ? <p class="error" role="alert">{err}</p> : <p class="muted">Starting…</p>;
  const check = () => run(async () => setChecked(await call<Check>("patching.enrol_check", { address: setup.address, ssh_user: "root", ssh_port: "22" })));
  const add = (k: Check["check"]) =>
    run(async () => {
      await call("patching.enrol", { address: k.address, name: setup.name, ssh_user: "root", ssh_port: "22", fingerprint: k.key.fingerprint, ack_fingerprint: true, ack_key: true });
      navigate("/devices");
    });
  return (
    <section class="card flow" aria-live="polite">
      <p>OpsDesk gets root on this server over SSH, and only from the server's own address ({setup.address}).</p>
      <h2>Run this on {setup.name}, as root</h2>
      <code class="cmd">{setup.command}</code>
      <div>
        <button type="button" class="btn secondary" onClick={() => copyText(setup.command).then((ok) => ok && setCopied(true))}>{copied ? "Copied" : "Copy command"}</button>
      </div>
      {checked?.warnings.map((w) => <p class="error" role="alert">{w}</p>)}
      {checked && (
        <>
          <p>OpsDesk sees this {checked.check.key.type} fingerprint. The command printed it too:</p>
          <code class="cmd">{checked.check.key.fingerprint}</code>
        </>
      )}
      {err && <p class="error" role="alert">{err}</p>}
      <div class="btn-row">
        {checked ? (
          <button type="button" class="btn" disabled={busy} onClick={() => add(checked.check)}>{busy ? "Adding…" : "They match, add the server"}</button>
        ) : (
          <button type="button" class="btn" disabled={busy} onClick={check}>{busy ? "Checking…" : "Check"}</button>
        )}
      </div>
    </section>
  );
}
