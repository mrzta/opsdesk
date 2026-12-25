// The server as a Proxmox guest: the link, snapshot options, and the snapshots taken before updates.
import { useState } from "preact/hooks";
import { call } from "../../../src/api";
import type { DeviceUpdates } from "../../../src/device-store";
import { ago } from "../../../src/format";
import { openPage } from "../../nav";
import type { Run } from "./choices";
import { question } from "./ui";
import { refreshStores } from "./util";

export function Proxmox({ u, run }: { u: DeviceUpdates; run: Run }) {
  const { host, pve } = u;
  const link = pve.link && pve.link.kind !== "none" ? pve.link : null;
  const [choice, setChoice] = useState(link ? `${link.pve_host_id}/${link.node}/${link.kind}/${link.vmid}` : "none");
  const [snapOn, setSnapOn] = useState(pve.link?.snapshot_on ?? true);
  const [vmstate, setVmstate] = useState(pve.link?.vmstate ?? false);
  const [soak, setSoak] = useState(String(pve.link?.soak_days ?? 3));
  if (!link && !pve.snaps.length && !pve.choices.length) return null;
  const rollBack = (id: number) =>
    question({
      title: `Roll ${host.name} back to this snapshot?`,
      lead: `Everything written on ${host.name} after the snapshot is lost and the guest restarts.`,
      typeName: host.name,
      button: "Roll back",
      danger: true,
      run: async (v) => {
        await call("patching.snapshot_rollback", { host_id: host.id, snap_id: id, confirm: v.typed });
        await refreshStores();
        return "Rollback started.";
      },
    });
  const remove = (id: number, name: string) =>
    question({
      title: `Delete snapshot ${name}?`,
      lead: "Deletes this snapshot permanently.",
      button: "Delete",
      danger: true,
      run: async () => {
        await call("patching.snapshot_delete", { host_id: host.id, snap_id: id });
        await refreshStores();
        return `Snapshot ${name} deleted.`;
      },
    });
  return (
    <>
      <h2 class="ph-section">Snapshots before updates</h2>
      {link && (
        <p>
          <button type="button" class="dk-link" onClick={() => openPage(`/devices/proxmox/${encodeURIComponent(link.pve_host_id)}/${link.kind}/${link.vmid}`)}>
            Runs on {link.pve_host_name || link.pve_host_id} as {link.kind === "qemu" ? "VM" : "CT"} {link.vmid}{link.guest_name ? ` (${link.guest_name})` : ""}
          </button>
          {!link.confirmed && " Suggested: confirm below."}
        </p>
      )}
      {pve.choices.length > 0 && (
        <div class="up-acts">
          <select aria-label="Proxmox guest" value={choice} onChange={(e) => setChoice(e.currentTarget.value)}>
            {pve.choices.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
            <option value="none">Not a Proxmox guest</option>
          </select>
          <button type="button" class="dk-btn up-sm" onClick={() => run("patching.guest_confirm", { host_id: host.id, choice }, "Proxmox guest link saved.")}>
            {link && !link.confirmed ? "Confirm guest" : "Save guest"}
          </button>
        </div>
      )}
      {link?.confirmed && (
        <form
          class="up-form"
          onSubmit={(e) => {
            e.preventDefault();
            run("patching.snapshot_options", { host_id: host.id, snapshot_on: snapOn, vmstate, soak_days: soak }, "Snapshot options saved.");
          }}
        >
          <label class="up-check"><input type="checkbox" checked={snapOn} onChange={(e) => setSnapOn(e.currentTarget.checked)} /> Take a snapshot before every system update OpsDesk runs</label>
          {link.kind === "qemu" && (
            <label class="up-check"><input type="checkbox" checked={vmstate} onChange={(e) => setVmstate(e.currentTarget.checked)} /> Include memory (a running VM resumes on roll back)</label>
          )}
          <label>Keep after a clean update (days)<input type="number" min={1} max={30} value={soak} onInput={(e) => setSoak(e.currentTarget.value)} /></label>
          <button type="submit" class="dk-btn up-sm">Save snapshot options</button>
        </form>
      )}
      <p class="dk-muted">
        {pve.will_snapshot ? `Updates start only after the snapshot succeeds (kept ${pve.link?.soak_days ?? 3} days after a clean run).` : `No snapshot before updates. ${pve.reason}`}
      </p>
      {pve.snaps.map((s) => (
        <div class="up-line" key={s.id}>
          <span class="up-cut" title={s.detail}>{s.name}</span>
          <span class="dk-muted">{ago(s.created)} · {s.state.replace(/_/g, " ")}</span>
          {["kept", "held", "rolled_back"].includes(s.state) && (
            <>
              <button type="button" class="dk-btn up-sm" onClick={() => rollBack(s.id)}>Roll back…</button>
              <button type="button" class="dk-btn up-sm" onClick={() => remove(s.id, s.name)}>Delete…</button>
            </>
          )}
        </div>
      ))}
    </>
  );
}
