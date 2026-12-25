// Proxmox guest link and pre-patch snapshots inside the device Updates tab.
import { useEffect, useState } from "preact/hooks";
import type { DeviceUpdates } from "../../device-store";
import { ago } from "../../format";
import { Confirm, op } from "../network/common";

type RunFn = <T>(fn: () => Promise<T>, done: string | ((r: T) => string)) => Promise<T | undefined>;

export function ProxmoxSection({
  updates,
  busy,
  run,
}: {
  updates: DeviceUpdates;
  busy: boolean;
  run: RunFn;
}) {
  const { host, pve } = updates;
  const curChoice = pve.link && pve.link.kind !== "none"
    ? `${pve.link.pve_host_id}/${pve.link.node}/${pve.link.kind}/${pve.link.vmid}`
    : "none";
  const [open, setOpen] = useState(false);

  const [choice, setChoice] = useState(curChoice);
  const [snapOn, setSnapOn] = useState(pve.link?.snapshot_on ?? true);
  const [vmstate, setVmstate] = useState(pve.link?.vmstate ?? false);
  const [soakDays, setSoakDays] = useState(String(pve.link?.soak_days ?? 3));
  const [rbId, setRbId] = useState<number | null>(null);
  const [rbConfirm, setRbConfirm] = useState("");

  useEffect(() => {
    setChoice(curChoice);
    setSnapOn(pve.link?.snapshot_on ?? true);
    setVmstate(pve.link?.vmstate ?? false);
    setSoakDays(String(pve.link?.soak_days ?? 3));
  }, [curChoice, pve.link?.snapshot_on, pve.link?.vmstate, pve.link?.soak_days]);

  // Most servers are not a guest of one's own Proxmox (guests are found by themselves): no panel for those.
  if ((!pve.link || pve.link.kind === "none") && !pve.snaps.length && !open) {
    if (!pve.choices.length || pve.link) return null;
    return (
      <p class="sub">
        <button type="button" class="btn-link" onClick={() => setOpen(true)}>Runs on your Proxmox server?</button>{" "}
        Link it, and OpsDesk takes a snapshot before updates.
      </p>
    );
  }
  const guestHref = pve.link && pve.link.kind !== "none"
    ? `/app/devices/proxmox/${encodeURIComponent(pve.link.pve_host_id)}/${pve.link.kind}/${pve.link.vmid}`
    : "";

  return (
    <section class="card flow" aria-label="Pre-patch snapshots">
      <h2 class="ph-section">Pre-patch snapshots</h2>
      {pve.link && pve.link.kind !== "none" && (
        <p class="sub">
          <a href={guestHref}>Runs on <strong>{pve.link.pve_host_name || pve.link.pve_host_id}</strong> as{" "}
          {pve.link.kind === "qemu" ? "VM" : "CT"} {pve.link.vmid}
          {pve.link.guest_name ? ` (${pve.link.guest_name})` : ""}</a>
          {!pve.link.confirmed ? " · suggested — confirm below" : ""}.
        </p>
      )}
      {pve.choices.length > 0 && (
        <form
          class="btn-row"
          onSubmit={(e) => {
            e.preventDefault();
            void run(
              () => op("patching.guest_confirm", { host_id: host.id, choice }),
              "Proxmox guest link saved.",
            );
          }}
        >
          <select aria-label="Proxmox guest" value={choice} onChange={(e) => setChoice(e.currentTarget.value)}>
            {pve.choices.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
            <option value="none">Not a Proxmox guest</option>
          </select>
          <button type="submit" class="btn secondary" disabled={busy}>
            {pve.link && !pve.link.confirmed ? "Confirm guest" : "Save guest"}
          </button>
        </form>
      )}
      {pve.link && pve.link.kind !== "none" && pve.link.confirmed && (
        <form
          class="net-form"
          onSubmit={(e) => {
            e.preventDefault();
            void run(
              () =>
                op("patching.snapshot_options", {
                  host_id: host.id,
                  snapshot_on: snapOn,
                  vmstate,
                  soak_days: soakDays,
                }),
              "Snapshot options saved.",
            );
          }}
        >
          <label class="check">
            <input type="checkbox" checked={snapOn} onChange={(e) => setSnapOn(e.currentTarget.checked)} />
            Take a snapshot before every OS update OpsDesk runs
          </label>
          {pve.link.kind === "qemu" && (
            <label class="check">
              <input type="checkbox" checked={vmstate} onChange={(e) => setVmstate(e.currentTarget.checked)} />
              Include RAM (resumes running VM on rollback)
            </label>
          )}
          <label class="field">
            <span>Keep after clean update (days)</span>
            <input type="number" min={1} max={30} value={soakDays} onInput={(e) => setSoakDays(e.currentTarget.value)} />
          </label>
          <div><button type="submit" class="btn secondary" disabled={busy}>Save snapshot options</button></div>
        </form>
      )}
      <p class="sub">
        {pve.will_snapshot
          ? `Updates start only after the snapshot succeeds (kept ${pve.link?.soak_days ?? 3} days after a clean run).`
          : `No snapshot before patching. ${pve.reason}`}
      </p>

      {pve.snaps.length > 0 && (
        <ul class="list">
          {pve.snaps.map((s) => (
            <li class="att-row" key={s.id}>
              <span class="who">
                <strong class="mono">{s.name}</strong>
                <span class="sub">
                  {ago(s.created)} · {s.state.replace(/_/g, " ")}
                  {s.detail ? ` · ${s.detail}` : ""}
                </span>
              </span>
              {(s.state === "kept" || s.state === "held" || s.state === "rolled_back") && (
                <span class="btn-row">
                  <button
                    type="button"
                    class="btn-link"
                    onClick={() => (setRbId(rbId === s.id ? null : s.id), setRbConfirm(""))}
                  >
                    Roll back
                  </button>
                  <Confirm
                    label="Delete"
                    title={`Delete snapshot ${s.name}?`}
                    confirmLabel="Delete"
                    secondary
                    busy={busy}
                    onConfirm={async () => {
                      await run(
                        () => op("patching.snapshot_delete", { host_id: host.id, snap_id: s.id }),
                        `Snapshot ${s.name} deleted.`,
                      );
                    }}
                  >
                    Deletes this pre-patch snapshot permanently.
                  </Confirm>
                </span>
              )}
            </li>
          ))}
        </ul>
      )}

      {rbId !== null && (
        <form
          class="confirm"
          onSubmit={(e) => {
            e.preventDefault();
            void run(
              () => op("patching.snapshot_rollback", { host_id: host.id, snap_id: rbId, confirm: rbConfirm.trim() }),
              "Rollback started.",
            ).then((ok) => ok && (setRbId(null), setRbConfirm("")));
          }}
        >
          <strong>Roll {host.name} back to this snapshot?</strong>
          <p class="muted">
            Everything written on {host.name} after the snapshot is lost and the guest restarts. Type{" "}
            <span class="mono">{host.name}</span> to confirm.
          </p>
          <input value={rbConfirm} autoComplete="off" placeholder={host.name} onInput={(e) => setRbConfirm(e.currentTarget.value)} required />
          <div class="btn-row">
            <button type="submit" class="btn danger" disabled={busy || rbConfirm.trim() !== host.name}>Roll back</button>
            <button type="button" class="btn secondary" onClick={() => setRbId(null)}>Cancel</button>
          </div>
        </form>
      )}
    </section>
  );
}
