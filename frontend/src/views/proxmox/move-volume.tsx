// Windows for moving or removing one disk: the server contract and dynamic schema do the
// Proxmox-specific validation, while this keeps the choice of old-copy deletion or detach plain.
import { useEffect, useState } from "preact/hooks";
import { call, read } from "../../api";
import { ask } from "../../modal";
import { failText } from "../../crash";
import { Check, Field, Status, sure } from "./bits";
import type { GuestRef } from "./data";
import { usePveHostJobs } from "./data";
import {
  checkValues,
  setOnly,
  SchemaForm,
  useChoices,
  useSchema,
  type Field as FormField,
  type Values,
} from "./form";

type PveConfigResult = {
  digest: string;
  values: Record<string, string>;
  parts: Record<string, Record<string, string | number | boolean>>;
  pending: { key: string; value: string; next: string; removed: boolean }[];
};

type StorageChoice = {
  storage?: string;
  name?: string;
  content?: string | string[];
};

type ActionAnswer = {
  message?: string;
  job?: string | { id?: string };
  wait_for_restart?: string[];
};

function diskKeys(values: Record<string, string>): string[] {
  return Object.keys(values).filter((key) =>
    /^(rootfs|scsi\d+|sata\d+|virtio\d+|ide\d+|unused\d+|mp\d*|tpmstate\d*)/.test(key)
    && !/\bmedia=cdrom\b/i.test(values[key] || "")
  );
}

function storageName(row: unknown): string {
  if (typeof row === "string") return row;
  if (!row || typeof row !== "object") return "";
  const x = row as StorageChoice;
  return x.storage || x.name || "";
}

function storageContent(row: unknown): string[] {
  if (!row || typeof row !== "object") return [];
  const c = (row as StorageChoice).content;
  return Array.isArray(c) ? c : typeof c === "string" ? c.split(",").map((x) => x.trim()).filter(Boolean) : [];
}

function fieldDefault(field: FormField): string | number | boolean {
  if (typeof field.default === "string" || typeof field.default === "number" || typeof field.default === "boolean") return field.default;
  return field.type === "boolean" ? false : "";
}

function initialValues(fields: FormField[]): Values {
  const values: Values = {};
  for (const field of fields) {
    if (!field.locked) values[field.key] = fieldDefault(field);
  }
  return values;
}

function actionFields(schema: { actions: { id: string; params: FormField[] }[] } | null, ids: string[]) {
  if (!schema) return [];
  for (const id of ids) {
    const found = schema.actions.find((a) => a.id === id);
    if (found) return found.params || [];
  }
  return [];
}

async function performAction(g: GuestRef, action: string, params: Record<string, unknown>, confirm = ""): Promise<ActionAnswer> {
  return call<ActionAnswer>("proxmox.action", {
    host_id: g.hostId,
    node: g.node,
    kind: g.kind,
    vmid: g.vmid,
    action,
    params,
    confirm,
  });
}

function MoveForm({ g, first, close, onDone }: { g: GuestRef; first: string; close: () => void; onDone?: (message?: string) => void }) {
  const schema = useSchema(g.hostId, g.kind === "qemu" ? "qemu" : "lxc");
  const choices = useChoices(g.hostId, g.node);
  const [config, setConfig] = useState<PveConfigResult | null>(null);
  const [loadError, setLoadError] = useState("");
  const [disk, setDisk] = useState(first);
  const [storage, setStorage] = useState("");
  const [deleteOld, setDeleteOld] = useState(false);
  const [typed, setTyped] = useState("");
  const [extra, setExtra] = useState<Values>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [jobId, setJobId] = useState("");
  const [jobNote, setJobNote] = useState("");
  const jobs = usePveHostJobs(g.hostId, () => onDone?.());

  useEffect(() => {
    if (!jobId) return;
    const job = jobs.find((item) => item.id === jobId);
    if (!job) return;
    if (job.state === "done") {
      setJobNote("");
      close();
      onDone?.("Disk move finished.");
    } else if (job.state === "failed") {
      setError(job.detail || "The disk move failed.");
      setJobNote("");
      setBusy(false);
    } else {
      setJobNote(job.detail || "Moving the disk. This window will close when it finishes.");
    }
  }, [jobs, jobId]);

  useEffect(() => {
    let stop = false;
    setConfig(null);
    setLoadError("");
    read<PveConfigResult>("proxmox.config", { host_id: g.hostId, node: g.node, kind: g.kind, vmid: g.vmid }).then(
      (r) => {
        if (stop) return;
        setConfig(r);
        const keys = diskKeys(r.values || {});
        setDisk((old) => old || keys[0] || "");
      },
      (e) => !stop && setLoadError(failText(e)),
    );
    return () => { stop = true; };
  }, [g.hostId, g.node, g.kind, g.vmid]);

  const fields = actionFields(schema.schema, ["move_volume"]);
  const exclude = new Set(["disk", "storage", "delete"]);
  const extraFields = fields.filter((f) => !exclude.has(f.key));
  useEffect(() => {
    setExtra(initialValues(extraFields));
  }, [schema.schema]);

  const storageRows = (choices.choices?.storages as unknown[] | undefined) || [];
  const wantedContent = g.kind === "lxc" ? ["rootdir"] : ["images"];
  const storages = storageRows
    .map((row) => ({ row, name: storageName(row) }))
    .filter((x) => x.name)
    .filter((x) => {
      const content = storageContent(x.row);
      return !content.length || content.some((kind) => wantedContent.includes(kind));
    })
    .map((x) => x.name)
    .filter((name) => name !== String(config?.values?.[disk] || "").split(":")[0]); // not where it is already
  useEffect(() => {
    setStorage((old) => (storages.includes(old) ? old : storages[0] || ""));
  }, [choices.choices, config, disk]);

  const diskOptions = diskKeys(config?.values || {});
  const errors = checkValues(extraFields, extra);

  async function submit(e: Event) {
    e.preventDefault();
    if (!disk || !storage) {
      setError(!disk ? "Choose the disk to move." : "Choose the destination storage.");
      return;
    }
    if (deleteOld && typed.trim() !== g.name) {
      setError(`Type ${g.name} to confirm deleting the old copy.`);
      return;
    }
    setBusy(true);
    setError("");
    try {
      const params: Record<string, unknown> = { disk, storage, ...(deleteOld ? { delete: true } : {}), ...setOnly(extraFields, extra) };
      const r = await performAction(g, "move_volume", params, deleteOld ? typed.trim() : "");
      const id = typeof r.job === "string" ? r.job : r.job?.id || "";
      if (id) {
        setJobId(id);
        setJobNote("Moving the disk. This window will close when it finishes.");
      } else {
        close();
        onDone?.("Disk moved.");
      }
    } catch (e) {
      setError(failText(e));
      setBusy(false);
    }
  }

  return (
    <form class="dk-form" onSubmit={(e) => void submit(e)}>
      <p>Move the disk to another storage. OpsDesk can keep the old copy or remove it after the copy is made.</p>
      {loadError && <p class="dk-err" role="alert">{loadError}</p>}
      {schema.error && <p class="dk-err" role="alert">{schema.error}</p>}
      {choices.error && <p class="dk-err" role="alert">{choices.error}</p>}
      {!config && !loadError && <p class="dk-muted" role="status">Reading the guest disks…</p>}
      {diskOptions.length > 0 && (
        <Field label="Disk">
          <select value={disk} onChange={(e) => setDisk(e.currentTarget.value)}>
            {diskOptions.map((key) => <option key={key} value={key}>{key}</option>)}
          </select>
        </Field>
      )}
      {diskOptions.length === 0 && config && <p class="px-warn">No movable disk was listed in the guest configuration.</p>}
      {storages.length > 0 && (
        <Field label="Destination storage">
          <select value={storage} onChange={(e) => setStorage(e.currentTarget.value)}>
            {storages.map((name) => <option key={name} value={name}>{name}</option>)}
          </select>
        </Field>
      )}
      {storages.length === 0 && choices.choices && config && <p class="px-warn">This server has no other storage for it.</p>}
      <Check checked={deleteOld} onChange={setDeleteOld}>Delete the old copy after it is moved</Check>
      {deleteOld && (
        <Field label={`Type ${g.name} to confirm deleting the old copy`}>
          <input value={typed} onInput={(e) => setTyped(e.currentTarget.value)} autoComplete="off" spellcheck={false} placeholder={g.name} />
        </Field>
      )}
      {extraFields.length > 0 && (
        <SchemaForm
          fields={extraFields}
          values={extra}
          onChange={setExtra}
          choices={choices.choices}
          errors={errors}
          disabled={busy}
        />
      )}
      <Status error={error} note={jobNote} />
      <div class="dk-actions">
        <button type="submit" class="dk-btn primary" disabled={busy || !disk || !storage || (deleteOld && typed.trim() !== g.name) || Object.keys(errors).length > 0}>
          {busy ? (jobId ? "Moving…" : "Starting…") : "Move disk"}
        </button>
        <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function openMoveVolume(g: GuestRef, disk = "", onDone?: (message?: string) => void) {
  void ask<void>(`Move a disk in ${g.name}`, (close) => (
    <MoveForm g={g} first={disk} close={() => close()} onDone={onDone} />
  ), true);
}

function RemoveForm({ g, diskKey, close, onDone }: { g: GuestRef; diskKey: string; close: () => void; onDone?: (message?: string) => void }) {
  const disk = diskKey;
  const [typed, setTyped] = useState("");
  const detached = /^unused\d+$/.test(diskKey); // an unused one is detached already
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [bootDisk, setBootDisk] = useState("");

  useEffect(() => {
    let stop = false;
    read<PveConfigResult>("proxmox.config", { host_id: g.hostId, node: g.node, kind: g.kind, vmid: g.vmid }).then(
      (r) => {
        if (stop) return;
        setBootDisk(String(r.values?.bootdisk || (g.kind === "lxc" ? "rootfs" : "") || ""));
      },
      () => undefined,
    );
    return () => { stop = true; };
  }, [g.hostId, g.node, g.kind, g.vmid]);

  async function detach() {
    if (disk === bootDisk || disk === "rootfs") {
      const ok = await sure(
        "Detach the boot disk?",
        `${g.name} may not start again while its boot disk is detached.`,
        "Detach boot disk",
        true,
      );
      if (!ok) return;
    }
    setBusy(true);
    setError("");
    setNote("");
    try {
      await performAction(g, "volume_remove", { disk });
      close();
      onDone?.("Disk detached.");
    } catch (e) {
      setError(failText(e));
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    setBusy(true);
    setError("");
    setNote("");
    try {
      await performAction(g, "volume_remove", { disk }, typed.trim());
      close();
      onDone?.("Disk deleted.");
    } catch (e) {
      setError(failText(e));
      setBusy(false);
    }
  }

  return (
    <div class="dk-form">
      <p>{detached ? "This deletes the disk and everything on it. It cannot be undone." : "The disk is taken out of this guest. What is on it stays: you find it under unused disks, to attach again or to delete."}</p>
      {(disk === bootDisk || disk === "rootfs") && (
        <p class="px-warn">This is the boot disk. Detaching it may prevent {g.name} from starting until it is attached again.</p>
      )}
      <Field label="Disk">
        <input value={disk} readOnly />
      </Field>
      {!detached && (
        <div class="dk-actions">
          <button type="button" class="dk-btn" disabled={busy || !disk.trim()} onClick={() => void detach()}>
            {busy ? "Detaching…" : "Detach disk"}
          </button>
          <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
        </div>
      )}
      {detached && (
        <>
          <Field label={`Type ${g.name} to confirm`}>
            <input value={typed} onInput={(e) => setTyped(e.currentTarget.value)} autoComplete="off" spellcheck={false} placeholder={g.name} />
          </Field>
          <Status error={error} note={note} />
          <div class="dk-actions">
            <button type="button" class="dk-btn danger" disabled={busy || typed.trim() !== g.name} onClick={() => void remove()}>
              {busy ? "Deleting…" : "Delete for good"}
            </button>
            <button type="button" class="dk-btn" disabled={busy} onClick={close}>Close</button>
          </div>
        </>
      )}
      {!detached && <Status error={error} note={note} />}
    </div>
  );
}

export function openRemoveVolume(g: GuestRef, disk = "", onDone?: (message?: string) => void) {
  void ask<void>(/^unused/.test(disk) ? `Delete a disk of ${g.name}` : `Detach a disk from ${g.name}`, (close) => (
    <RemoveForm g={g} diskKey={disk} close={() => close()} onDone={onDone} />
  ), true);
}
