// Take a machine off OpsDesk for good, after typing its name: its VPN profile when it has one, and its place
// among the managed machines.
import { useState } from "preact/hooks";
import { call } from "../src/api";
import { ask, sayWarnings } from "../src/modal";
import { load, loadAttention } from "../src/store";
import type { Device } from "../src/types";
import { errText } from "./pieces";

function Sure({ device, close }: { device: Device; close: (done?: boolean) => void }) {
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const vpn = device.vpn?.name;
  const name = vpn ?? device.host_name;
  async function remove(e: Event) {
    e.preventDefault();
    if (busy || typed.trim() !== name) return;
    setBusy(true);
    setError("");
    try {
      const r = await (vpn
        ? call<{ warnings: string[] }>("clients.remove", { name: vpn, confirm: vpn })
        : call<{ warnings: string[] }>("patching.remove_host", { host_id: device.host_id, confirm: name }));
      sayWarnings(r.warnings);
      await Promise.all([load(), loadAttention()]);
      close(true);
    } catch (e) {
      setError(errText(e));
      setBusy(false);
    }
  }
  return (
    <form class="dk-form" onSubmit={(e) => void remove(e)}>
      <p>
        {vpn
          ? "Deletes its VPN profile and keys for good, and OpsDesk stops managing it. Its history is kept."
          : "OpsDesk no longer updates or watches it. Its history is kept."}
      </p>
      <label class="dk-field">
        <span>Type <strong>{name}</strong> to confirm</span>
        <input value={typed} autoFocus autoComplete="off" spellcheck={false} onInput={(e) => setTyped(e.currentTarget.value)} />
      </label>
      {error && <p class="dk-err" role="alert">{error}</p>}
      <div class="dk-actions">
        <button type="submit" class="dk-btn danger" disabled={busy || typed.trim() !== name}>{busy ? "Removing…" : "Remove"}</button>
        <button type="button" class="dk-btn" disabled={busy} onClick={() => close()}>Cancel</button>
      </div>
    </form>
  );
}

export async function removeMachine(device: Device): Promise<boolean> {
  return !!(await ask<boolean>(`Remove ${device.name} from OpsDesk?`, (close) => <Sure device={device} close={close} />, true));
}
