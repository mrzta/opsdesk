// Windows for putting a backup back: as a new guest, over an existing one, or deleting it.
import { useEffect, useState } from "preact/hooks";
import { call, read } from "../../api";
import { ask } from "../../modal";
import { failText } from "../../crash";
import {
  backupKind, nextNumber, storageFor, storageWithMostFree, type GuestRef, type PveBackupItem,
  type PveContentItem, type PveOptions,
} from "./data";
import { Field, Nothing, OptionsGate, Status, useSubmit } from "./bits";

function RestoreFields({ hostId, node, options, backups, failed, backup, close, onDone }: {
  hostId: string; node: string; options: PveOptions; backups: PveBackupItem[] | null; failed: string[]; backup?: PveBackupItem;
  close: () => void; onDone?: () => void;
}) {
  const [volid, setVolid] = useState(backup?.volid ?? backups?.[0]?.volid ?? "");
  const selected = backup ?? backups?.find((b) => b.volid === volid);
  const kind = selected ? backupKind(selected.volid, selected.name) : "lxc";
  const content = kind === "lxc" ? "rootdir" : "images";
  const [vmid, setVmid] = useState(String(nextNumber(options)));
  const [storage, setStorage] = useState(storageWithMostFree(options, content));
  const { busy, error, submit } = useSubmit(close, onDone);
  useEffect(() => {
    if (selected) setStorage(storageWithMostFree(options, backupKind(selected.volid, selected.name) === "lxc" ? "rootdir" : "images"));
  }, [volid]);
  const warnings = failed.map((w) => <p key={w} class="px-warn" role="status">{w}</p>);
  if (!backups || backups.length === 0) {
    return (
      <>
        {warnings}
        {!failed.length && <Nothing title="No backups on this host">No backup storage has a backup to restore.</Nothing>}
        <div class="dk-actions"><button type="button" class="dk-btn" onClick={close}>Close</button></div>
      </>
    );
  }
  return (
    <form
      class="dk-form"
      onSubmit={(e) => {
        e.preventDefault();
        if (!selected) return;
        void submit(() => call("proxmox.restore", {
          host_id: hostId, node, kind: backupKind(selected.volid, selected.name), vmid: Number(vmid),
          volid: selected.volid, storage, unique: false, overwrite: false,
        }));
      }}
    >
      {warnings}
      <Field label="Backup">
        <select value={volid} onChange={(e) => setVolid(e.currentTarget.value)} disabled={!!backup}>
          {backups.map((b) => <option key={`${b.storage}/${b.volid}`} value={b.volid}>{b.name} ({b.storage})</option>)}
        </select>
      </Field>
      <div class="px-grid2">
        <Field label="New number"><input inputMode="numeric" value={vmid} onInput={(e) => setVmid(e.currentTarget.value)} required /></Field>
        <Field label="Storage">
          <select value={storage} onChange={(e) => setStorage(e.currentTarget.value)}>
            {storageFor(options, content).map((s) => <option key={s.storage} value={s.storage}>{s.storage}</option>)}
          </select>
        </Field>
      </div>
      <p class="dk-muted">It is restored as a new {kind === "lxc" ? "container" : "virtual machine"}. Nothing already on the host changes.</p>
      <Status error={error} note="" />
      <div class="dk-actions">
        <button type="submit" class="dk-btn primary" disabled={busy || !selected || !vmid}>{busy ? "Starting…" : "Restore"}</button>
        <button type="button" class="dk-btn" onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

function RestoreForm({ hostId, node, backupStorages, backup, close, onDone }: {
  hostId: string; node: string; backupStorages: string[]; backup?: PveBackupItem; close: () => void; onDone?: () => void;
}) {
  const [all, setAll] = useState<PveBackupItem[] | null>(backup ? [backup] : null);
  const [failed, setFailed] = useState<string[]>([]);
  const key = backupStorages.join("|");
  return (
    <OptionsGate hostId={hostId} node={node}>
      {(options) => (
        <RestoreChooser hostId={hostId} node={node} options={options} backupStorages={backupStorages} backup={backup} all={all} setAll={setAll} failed={failed} setFailed={setFailed} key={key} close={close} onDone={onDone} />
      )}
    </OptionsGate>
  );
}

function RestoreChooser({ hostId, node, options, backupStorages, backup, all, setAll, failed, setFailed, close, onDone }: {
  hostId: string; node: string; options: PveOptions; backupStorages: string[]; backup?: PveBackupItem;
  all: PveBackupItem[] | null; setAll: (rows: PveBackupItem[] | null) => void; close: () => void; onDone?: () => void;
  failed: string[]; setFailed: (why: string[]) => void;
}) {
  useEffect(() => {
    if (backup) return;
    let stop = false;
    void (async () => {
      const rows: PveBackupItem[] = [];
      const why: string[] = [];
      for (const storage of backupStorages) {
        try {
          const r = await read<{ items: PveContentItem[] }>("proxmox.content", { host_id: hostId, node, storage, content: "backup" });
          for (const it of r.items) rows.push({ ...it, storage });
        } catch (e) {
          why.push(`Could not read backups on ${storage}: ${failText(e)}`); // and go on to the others
        }
      }
      if (!stop) (setFailed(why), setAll(rows));
    })();
    return () => {
      stop = true;
    };
  }, [hostId, node, backupStorages.join("|"), !!backup]);
  const shown = backup ? [backup] : all;
  if (!shown) return <p class="dk-muted" role="status">Reading backups…</p>;
  return <RestoreFields hostId={hostId} node={node} options={options} backups={shown} failed={failed} backup={backup} close={close} onDone={onDone} />;
}

export function openRestore(ctx: { hostId: string; hostName: string; node: string; backupStorages: string[]; backup?: PveBackupItem; onDone?: () => void }) {
  void ask<void>(ctx.backup ? `Restore ${ctx.backup.name}` : "Restore a backup", (close) => (
    <RestoreForm hostId={ctx.hostId} node={ctx.node} backupStorages={ctx.backupStorages} backup={ctx.backup} close={() => close()} onDone={ctx.onDone} />
  ), true);
}

function RestoreOverFields({ g, backup, options, close, onDone }: { g: GuestRef; backup: PveBackupItem; options: PveOptions; close: () => void; onDone?: () => void }) {
  const content = g.kind === "lxc" ? "rootdir" : "images";
  const [storage, setStorage] = useState(storageWithMostFree(options, content));
  const [typed, setTyped] = useState("");
  const stopped = g.status === "stopped";
  const { busy, error, submit } = useSubmit(close, onDone);
  return (
    <form
      class="dk-form"
      onSubmit={(e) => {
        e.preventDefault();
        void submit(() => call("proxmox.restore", {
          host_id: g.hostId, node: g.node, kind: g.kind, vmid: g.vmid,
          volid: backup.volid, storage, overwrite: true, name: g.name,
        }));
      }}
    >
      <p>This replaces {g.name}'s disks with <span class="px-mono">{backup.name}</span>. What is on it now is lost.</p>
      {!stopped && <p class="px-warn">Stop the guest first, then restore over it.</p>}
      <Field label="Storage">
        <select value={storage} onChange={(e) => setStorage(e.currentTarget.value)}>
          {storageFor(options, content).map((s) => <option key={s.storage} value={s.storage}>{s.storage}</option>)}
        </select>
      </Field>
      <Field label={`Type ${g.name} to confirm`}>
        <input value={typed} onInput={(e) => setTyped(e.currentTarget.value)} autoComplete="off" spellcheck={false} placeholder={g.name} />
      </Field>
      <Status error={error} note="" />
      <div class="dk-actions">
        <button type="submit" class="dk-btn danger" disabled={busy || !stopped || typed.trim() !== g.name}>{busy ? "Starting…" : "Restore over it"}</button>
        <button type="button" class="dk-btn" onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function openRestoreOver(g: GuestRef, backup: PveBackupItem, onDone?: () => void) {
  void ask<void>(`Restore over ${g.name}?`, (close) => (
    <OptionsGate hostId={g.hostId} node={g.node}>
      {(options) => <RestoreOverFields g={g} backup={backup} options={options} close={() => close()} onDone={onDone} />}
    </OptionsGate>
  ), true);
}

function DeleteBackupForm({ hostId, node, storage, item, close, onDone }: {
  hostId: string; node: string; storage: string; item: PveContentItem; close: () => void; onDone?: () => void;
}) {
  const { busy, error, submit } = useSubmit(close, onDone);
  return (
    <div class="dk-form">
      <p>Delete <span class="px-mono">{item.name}</span> from {storage}? It cannot be brought back.</p>
      <Status error={error} note="" />
      <div class="dk-actions">
        <button type="button" class="dk-btn danger" disabled={busy} onClick={() => void submit(() => call("proxmox.backup_delete", {
          host_id: hostId, node, storage, volid: item.volid,
        }))}>{busy ? "Starting…" : "Delete backup"}</button>
        <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </div>
  );
}

export function openDeleteBackup(ctx: { hostId: string; node: string; storage: string; item: PveContentItem; onDone?: () => void }) {
  void ask<void>("Delete backup?", (close) => (
    <DeleteBackupForm hostId={ctx.hostId} node={ctx.node} storage={ctx.storage} item={ctx.item} close={() => close()} onDone={ctx.onDone} />
  ), true);
}
