// One guest's backups on every backup storage: what exists, and restoring or deleting it.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { ago, bytes } from "../../format";
import { usePveHostJobs, type GuestRef, type PveBackupItem, type PveContentItem, type PveView } from "./data";
import { openBackupNow } from "./guest-forms";
import { openDeleteBackup, openRestore, openRestoreOver } from "./restore";
import { Menu, menuPoint, type MenuAt } from "./menu";
import { Nothing } from "./bits";
import { failText } from "../../crash";

export function Backups({ g, view, reloadAll }: { g: GuestRef; view: PveView; reloadAll: () => Promise<void> }) {
  const [rows, setRows] = useState<PveBackupItem[] | null>(null);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [n, setN] = useState(0);
  const [menu, setMenu] = useState<MenuAt | null>(null);
  usePveHostJobs(g.hostId, () => setN((x) => x + 1));
  useEffect(() => {
    let stop = false;
    setRows(null);
    setWarnings([]);
    void (async () => {
      const all: PveBackupItem[] = [];
      const failed: string[] = [];
      for (const storage of view.backup_storages) {
        try {
          const r = await read<{ items: PveContentItem[] }>("proxmox.content", { host_id: g.hostId, node: g.node, storage, content: "backup" });
          for (const it of r.items) if (it.vmid === g.vmid) all.push({ ...it, storage });
        } catch (e) {
          failed.push(`Could not read backups on ${storage}: ${failText(e)}`);
        }
      }
      if (!stop) {
        setRows(all);
        setWarnings(failed);
      }
    })();
    return () => {
      stop = true;
    };
  }, [g.hostId, g.node, g.vmid, view.backup_storages.join("|"), n]);
  const done = () => {
    setN((x) => x + 1);
    void reloadAll();
  };
  const schedule = g.job ? `Covered by a backup schedule: ${g.job.schedule || "scheduled"} to ${g.job.storage || "backup"}.` : "Not covered by a backup schedule.";
  const itemsFor = (b: PveBackupItem) => [
    { label: "Restore as copy…", run: () => openRestore({ hostId: g.hostId, hostName: g.hostName, node: g.node, backupStorages: view.backup_storages, backup: b, onDone: done }) },
    { label: "Restore over…", run: () => openRestoreOver(g, b, done) },
    ...(b.protected ? [] : [{ label: "Delete…", danger: true, run: () => openDeleteBackup({ hostId: g.hostId, node: g.node, storage: b.storage, item: b, onDone: done }) }]),
  ];
  return (
    <section class="px-section" aria-label="Backups">
      <div class="px-head">
        <button type="button" class="dk-btn" onClick={() => openBackupNow(g, done)}>Back up now</button>
      </div>
      <p class="dk-muted">{schedule}</p>
      {warnings.map((w) => <p class="px-warn" role="status">{w}</p>)}
      {!rows && <p class="dk-muted" role="status">Reading backups…</p>}
      {rows && rows.length === 0 && warnings.length === 0 && <Nothing title="No backups for this guest">Use "Back up now" to make one.</Nothing>}
      {rows && rows.length > 0 && (
        <ul class="px-rows">
          {rows.map((b) => {
            const other = b.notes && g.name && !b.notes.toLowerCase().includes(g.name.toLowerCase());
            return (
              <li key={`${b.storage}/${b.volid}`} onContextMenu={(e) => { e.preventDefault(); const at = menuPoint(e); setMenu({ ...at, title: b.name, items: itemsFor(b) }); }}>
                <span class="px-two">
                  <strong class="px-mono">{b.name}</strong>
                  <small>
                    {b.storage} · {bytes(b.size)} · {b.ctime ? ago(b.ctime) : "—"}
                    {other ? <> · <span class="px-warn">From another guest: {b.notes}</span></> : b.notes ? ` · ${b.notes}` : ""}
                    {b.protected ? " · Protected" : ""}
                  </small>
                </span>
                <span class="px-acts">
                  <button type="button" class="dk-btn" onClick={() => openRestore({ hostId: g.hostId, hostName: g.hostName, node: g.node, backupStorages: view.backup_storages, backup: b, onDone: done })}>Restore as copy</button>
                  <button type="button" class="dk-btn" onClick={() => openRestoreOver(g, b, done)}>Restore over</button>
                  {!b.protected && (
                    <button type="button" class="dk-btn danger" onClick={() => openDeleteBackup({ hostId: g.hostId, node: g.node, storage: b.storage, item: b, onDone: done })}>Delete</button>
                  )}
                </span>
              </li>
            );
          })}
        </ul>
      )}
      {menu && <Menu at={menu} onClose={() => setMenu(null)} />}
    </section>
  );
}
