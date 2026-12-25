// Take a machine off OpsDesk for good, after typing its name: its VPN profile when it has one, and its place
// among the managed machines.
import { useState } from "preact/hooks";
import { call } from "./api";
import { failText } from "./crash";
import { ask, sayWarnings } from "./modal";
import { load, loadAttention, useAttention, useDevices } from "./store";
import type { AttentionItem, Device } from "./types";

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
      setError(failText(e));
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

/** The machine a "was deleted in Proxmox" item is about; undefined for every other item. */
export function useGone(item: AttentionItem): Device | undefined {
  const { devices } = useDevices();
  const { target } = item;
  return item.id.endsWith(":gone") && target.kind === "device" ? devices.find((d) => d.id === target.id) : undefined;
}

/** The website's button for one item: Remove for a machine that is gone, else a link to the place that fixes it. */
export function FixButton({ item, label, main = false }: { item: AttentionItem; label: string; main?: boolean }) {
  const gone = useGone(item);
  const cls = main ? "bt go" : "bt";
  if (gone) return <button type="button" class={cls} onClick={() => void removeMachine(gone)}>Remove…</button>;
  return <a class={cls} href={item.target.url}>{label}</a>;
}

/** On the website's page of a machine that was deleted in Proxmox: what happened, and the way out. */
export function GoneNotice({ device, onRemoved }: { device: Device; onRemoved: () => void }) {
  const { items } = useAttention();
  const item = items.find((i) => i.id === `patch-${device.host_id}:gone`);
  if (!item) return null;
  return (
    <div class="uo-status" role="status">
      <span class="uo-status-dot" aria-hidden="true" />
      <strong>{item.title}. {item.detail}</strong>
      <div class="uo-status-actions">
        <button type="button" class="bt go" onClick={() => void removeMachine(device).then((done) => done && onRemoved())}>Remove…</button>
      </div>
    </div>
  );
}
