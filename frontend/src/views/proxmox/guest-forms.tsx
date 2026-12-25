// Windows for taking a snapshot, backing up now, and copying a guest.
import { useState } from "preact/hooks";
import { call } from "../../api";
import { ask } from "../../modal";
import { nextNumber, storageFor, storageWithMostFree, type GuestRef, type PveOptions } from "./data";
import { Check, Field, OptionsGate, Status, useSubmit } from "./bits";

function SnapshotForm({ g, close, onDone }: { g: GuestRef; close: () => void; onDone?: () => void }) {
  const [note, setNote] = useState("");
  const [ram, setRam] = useState(false);
  const { busy, error, submit } = useSubmit(close, onDone);
  if (g.blockers.length > 0) {
    return (
      <>
        <p class="px-warn">Proxmox cannot snapshot this guest: {g.blockers.join("; ")}.</p>
        <div class="dk-actions"><button type="button" class="dk-btn" onClick={close}>Close</button></div>
      </>
    );
  }
  return (
    <form
      class="dk-form"
      onSubmit={(e) => {
        e.preventDefault();
        void submit(() => call("proxmox.snapshot", { host_id: g.hostId, node: g.node, kind: g.kind, vmid: g.vmid, note, vmstate: ram }));
      }}
    >
      <Field label="Note (optional)">
        <input value={note} maxLength={80} onInput={(e) => setNote(e.currentTarget.value)} placeholder="Before an upgrade" />
      </Field>
      {g.kind === "qemu" && <Check checked={ram} onChange={setRam}>Include memory (RAM)</Check>}
      <Status error={error} note="" />
      <div class="dk-actions">
        <button type="submit" class="dk-btn primary" disabled={busy}>{busy ? "Taking snapshot…" : "Take snapshot"}</button>
        <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function openSnapshot(g: GuestRef, onDone?: () => void) {
  void ask<void>(`Take a snapshot of ${g.name}`, (close) => <SnapshotForm g={g} close={() => close()} onDone={onDone} />, true);
}

function BackupForm({ g, close, onDone }: { g: GuestRef; close: () => void; onDone?: () => void }) {
  const [storage, setStorage] = useState(g.backupStorages[0] ?? "");
  const [mode, setMode] = useState("snapshot");
  const { busy, error, submit } = useSubmit(close, onDone);
  if (!g.backupStorages.length) {
    return (
      <>
        <p class="px-warn">This host has no storage that takes backups.</p>
        <div class="dk-actions"><button type="button" class="dk-btn" onClick={close}>Close</button></div>
      </>
    );
  }
  return (
    <form
      class="dk-form"
      onSubmit={(e) => {
        e.preventDefault();
        void submit(() => call("proxmox.backup", { host_id: g.hostId, node: g.node, kind: g.kind, vmid: g.vmid, storage, mode }));
      }}
    >
      <Field label="Storage">
        <select value={storage} onChange={(e) => setStorage(e.currentTarget.value)}>
          {g.backupStorages.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
      </Field>
      <Field label="How">
        <select value={mode} onChange={(e) => setMode(e.currentTarget.value)}>
          <option value="snapshot">Keep it running (snapshot)</option>
          <option value="suspend">Pause it while copying (suspend)</option>
          <option value="stop">Stop it while copying (stop)</option>
        </select>
      </Field>
      <Status error={error} note="" />
      <div class="dk-actions">
        <button type="submit" class="dk-btn primary" disabled={busy}>{busy ? "Starting…" : "Back up now"}</button>
        <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function openBackupNow(g: GuestRef, onDone?: () => void) {
  void ask<void>(`Back up ${g.name} now?`, (close) => <BackupForm g={g} close={() => close()} onDone={onDone} />, true);
}

function CloneFields({ g, options, close, onDone }: { g: GuestRef; options: PveOptions; close: () => void; onDone?: () => void }) {
  const content = g.kind === "lxc" ? "rootdir" : "images";
  const [name, setName] = useState(`${g.name}-copy`);
  const [newid, setNewid] = useState(String(nextNumber(options)));
  const [storage, setStorage] = useState(storageWithMostFree(options, content));
  const { busy, error, submit } = useSubmit(close, onDone);
  return (
    <form
      class="dk-form"
      onSubmit={(e) => {
        e.preventDefault();
        void submit(() => call("proxmox.clone", {
          host_id: g.hostId, node: g.node, kind: g.kind, vmid: g.vmid, newid: Number(newid), name: name.trim(), storage,
        }));
      }}
    >
      <p class="dk-muted">A full copy of {g.name} is made with its own number and disks.</p>
      <Field label="New name"><input value={name} onInput={(e) => setName(e.currentTarget.value)} required /></Field>
      <div class="px-grid2">
        <Field label="New number"><input inputMode="numeric" value={newid} onInput={(e) => setNewid(e.currentTarget.value)} required /></Field>
        <Field label="Storage">
          <select value={storage} onChange={(e) => setStorage(e.currentTarget.value)}>
            {storageFor(options, content).map((s) => <option key={s.storage} value={s.storage}>{s.storage}</option>)}
          </select>
        </Field>
      </div>
      <Status error={error} note="" />
      <div class="dk-actions">
        <button type="submit" class="dk-btn primary" disabled={busy || !name.trim() || !newid}>{busy ? "Starting…" : "Copy"}</button>
        <button type="button" class="dk-btn" onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function openClone(g: GuestRef, onDone?: () => void) {
  void ask<void>(`Copy ${g.name}`, (close) => (
    <OptionsGate hostId={g.hostId} node={g.node}>
      {(options) => <CloneFields g={g} options={options} close={() => close()} onDone={onDone} />}
    </OptionsGate>
  ), true);
}
