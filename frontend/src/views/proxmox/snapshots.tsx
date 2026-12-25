// One guest's snapshots: what exists, what OpsDesk made, and rolling back or deleting it.
import { useState } from "preact/hooks";
import { call } from "../../api";
import { ago } from "../../format";
import type { GuestRef, PveGuestDetail } from "./data";
import { openRollback } from "./power";
import { openSnapshot } from "./guest-forms";
import { Menu, menuPoint, type MenuAt } from "./menu";
import { Status, sure } from "./bits";
import { failText } from "../../crash";

export function Snapshots({ g, detail, reloadAll }: { g: GuestRef; detail: PveGuestDetail; reloadAll: () => Promise<void> }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [menu, setMenu] = useState<MenuAt | null>(null);
  async function del(name: string) {
    if (!(await sure(`Delete snapshot ${name}?`, "Deletes this OpsDesk snapshot permanently.", "Delete", true))) return;
    setBusy(true);
    setError("");
    setNote("");
    try {
      await call("proxmox.snapshot_delete", { host_id: g.hostId, node: g.node, kind: g.kind, vmid: g.vmid, name });
      setNote(`Snapshot ${name} deleted.`);
      await reloadAll();
    } catch (e) {
      setError(failText(e));
    } finally {
      setBusy(false);
    }
  }
  const menuFor = (name: string) => [
    { label: "Roll back…", run: () => openRollback(g, name, () => void reloadAll()) },
    { label: "Delete…", danger: true, off: busy, run: () => void del(name) },
  ];
  return (
    <section class="px-section" aria-label="Snapshots">
      <div class="px-head">
        <button type="button" class="dk-btn" disabled={g.blockers.length > 0} onClick={() => openSnapshot(g, () => void reloadAll())}>Take snapshot</button>
      </div>
      <Status error={error} note={note} />
      {g.blockers.length > 0 && <p class="px-warn">Proxmox cannot snapshot this guest: {g.blockers.join("; ")}.</p>}
      {detail.snapshots.length === 0 && <p class="dk-muted">No snapshots yet.</p>}
      {detail.snapshots.length > 0 && (
        <ul class="px-rows">
          {detail.snapshots.map((s) => (
            <li key={s.name} onContextMenu={(e) => { if (!s.ours) return; e.preventDefault(); const at = menuPoint(e); setMenu({ ...at, title: s.name, items: menuFor(s.name) }); }}>
              <span class="px-two">
                <strong class="px-mono">{s.name}</strong>
                <small>
                  {s.snaptime ? ago(s.snaptime) : "—"}{s.vmstate ? " · with memory" : ""}
                  {s.description ? ` · ${s.description}` : ""}
                </small>
              </span>
              {s.ours ? (
                <span class="px-acts">
                  <button type="button" class="dk-btn" onClick={() => openRollback(g, s.name, () => void reloadAll())}>Roll back</button>
                  <button type="button" class="dk-btn danger" disabled={busy} onClick={() => void del(s.name)}>Delete</button>
                </span>
              ) : <span class="dk-muted">Made in Proxmox</span>}
            </li>
          ))}
        </ul>
      )}
      {menu && <Menu at={menu} onClose={() => setMenu(null)} />}
    </section>
  );
}
