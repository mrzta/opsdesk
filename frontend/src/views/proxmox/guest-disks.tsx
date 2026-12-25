import { useEffect, useMemo, useState } from "preact/hooks";
import { ApiFailure, call, read } from "../../api";
import { failText } from "../../crash";
import { bytes } from "../../format";
import { ask } from "../../modal";
import { Check, Field, Status, Wait } from "./bits";
import { isStaleError, type GuestRef } from "./data";
import { RiskWindow, SchemaForm, checkValues, useChoices, useSchema } from "./form";
import type { Choices, Field as SchemaField, Values } from "./form/types";
import { openMoveVolume, openRemoveVolume } from "./move-volume";
import "./guest-disks.css";
type PendingEntry = { key: string; value?: string; next?: string; removed?: boolean };
type ConfigData = { digest: string; values: Record<string, string>;
  parts: Record<string, Record<string, string | number | boolean>>; pending: PendingEntry[] };
type ConfigSetResult = { message?: string };
type StorageChoice = { storage: string; content: string[]; avail?: number; total?: number; used?: number };
type IsoChoice = { volid: string; name: string };
type DiskItem = {
  key: string; raw: string; parts: Record<string, string | number | boolean>; volid: string;
  storage: string; sizeText: string; mount: string; cdrom: boolean;
  special: boolean; passthrough: boolean; resizable: boolean; movable: boolean;
  detachable: boolean; boot: boolean; pending: PendingEntry | null; flags: string[];
};
const LXC_DISK = /^(rootfs|mp\d+)$/;
const QEMU_BUS = /^(scsi|virtio|sata|ide)(\d+)$/;
const QEMU_SPECIAL = /^(efidisk|tpmstate)\d+$/;
const UNUSED = /^unused(\d+)$/;
const BUS_LIMIT: Record<string, number> = { scsi: 31, virtio: 16, sata: 6, ide: 4 };
const BUS_LABEL: Record<string, string> = { scsi: "SCSI", virtio: "VirtIO", sata: "SATA", ide: "IDE" };
function readStorages(choices: Choices | null): StorageChoice[] {
  const raw = (choices as { storages?: unknown } | null)?.storages;
  if (!Array.isArray(raw)) return [];
  const out: StorageChoice[] = [];
  for (const item of raw) {
    if (!item || typeof item !== "object") continue;
    const s = item as Record<string, unknown>;
    if (typeof s.storage !== "string" || !s.storage) continue;
    const content = Array.isArray(s.content) ? s.content.filter((v): v is string => typeof v === "string") : typeof s.content === "string" ? s.content.split(",").map((v) => v.trim()).filter(Boolean) : [];
    out.push({ storage: s.storage, content,
      avail: typeof s.avail === "number" ? s.avail : undefined,
      total: typeof s.total === "number" ? s.total : undefined,
      used: typeof s.used === "number" ? s.used : undefined });
  }
  return out;
}
function readIsos(choices: Choices | null): IsoChoice[] {
  const raw = (choices as { isos?: unknown } | null)?.isos;
  if (!Array.isArray(raw)) return [];
  const out: IsoChoice[] = [];
  for (const item of raw) {
    if (!item || typeof item !== "object") continue;
    const i = item as Record<string, unknown>;
    if (typeof i.volid !== "string" || !i.volid) continue;
    out.push({ volid: i.volid, name: typeof i.name === "string" && i.name ? i.name : i.volid.split("/").pop() || i.volid });
  }
  return out;
}
function freeBytesIn(s: StorageChoice): number | null {
  if (typeof s.avail === "number") return s.avail;
  return typeof s.total === "number" && typeof s.used === "number" ? Math.max(0, s.total - s.used) : null;
}
function storagesFor(choices: Choices | null, content: string): StorageChoice[] {
  const all = readStorages(choices);
  const matching = all.filter((s) => s.content.length === 0 || s.content.includes(content));
  const pool = matching.length ? matching : all;
  return [...pool].sort((a, b) => (freeBytesIn(b) ?? 0) - (freeBytesIn(a) ?? 0));
}
function parseSize(raw: unknown): string {
  if (raw === undefined || raw === null || raw === "") return "";
  const s = String(raw).trim();
  const m = /^(\d+(?:\.\d+)?)\s*([KMGTPE])?(?:i?B)?$/i.exec(s);
  if (!m) return s;
  const mult: Record<string, number> = { "": 1, K: 1024, M: 1024 ** 2, G: 1024 ** 3, T: 1024 ** 4, P: 1024 ** 5, E: 1024 ** 6 };
  const num = Number(m[1]);
  return Number.isFinite(num) ? bytes(Math.round(num * (mult[(m[2] ?? "").toUpperCase()] ?? 1))) : s;
}
function extractVolid(raw: string, parts: Record<string, string | number | boolean>): string {
  if (typeof parts.volume === "string" && parts.volume) return parts.volume;
  if (typeof parts.file === "string" && parts.file) return parts.file;
  const first = raw.split(",")[0]?.trim() ?? "";
  return first && !first.includes("=") ? first : "";
}
function storageFromVolid(volid: string): string {
  if (!volid || volid === "none" || volid.startsWith("/")) return "";
  const i = volid.indexOf(":");
  return i > 0 ? volid.slice(0, i) : "";
}
function bootKeys(value: string | undefined): Set<string> {
  const out = new Set<string>();
  if (!value) return out;
  const m = /(?:^|,)order=([^,]+)/.exec(value);
  if (!m) return out;
  for (const part of m[1].split(";")) if (part.trim()) out.add(part.trim());
  return out;
}
function flags(parts: Record<string, string | number | boolean>): string[] {
  const out: string[] = [];
  const on = (v: unknown) => v === 1 || v === "1" || v === true || v === "on";
  const off = (v: unknown) => v === 0 || v === "0" || v === false;
  if (on(parts.ro)) out.push("read-only");
  if (off(parts.backup)) out.push("no backup");
  if (on(parts.ssd)) out.push("SSD");
  if (on(parts.discard)) out.push("discard");
  if (on(parts.iothread)) out.push("iothread");
  if (typeof parts.cache === "string" && parts.cache && parts.cache !== "none") out.push(`cache ${parts.cache}`);
  if (off(parts.replicate)) out.push("no replication");
  return out;
}
function parseDisks(cfg: ConfigData, kind: "lxc" | "qemu"): { active: DiskItem[]; unused: DiskItem[] } {
  const boot = bootKeys(cfg.values.boot);
  const pending = new Map(cfg.pending?.map((p) => [p.key, p]) ?? []);
  const keys = new Set([...Object.keys(cfg.values), ...Object.keys(cfg.parts)]);
  const active: DiskItem[] = [];
  const unused: DiskItem[] = [];
  for (const key of keys) {
    const isUnused = UNUSED.test(key);
    const isLxc = kind === "lxc" && LXC_DISK.test(key);
    const bus = kind === "qemu" ? QEMU_BUS.exec(key) : null;
    const special = kind === "qemu" && QEMU_SPECIAL.test(key);
    if (!isUnused && !isLxc && !bus && !special) continue;
    const raw = cfg.values[key] ?? "";
    const parts = cfg.parts[key] ?? {};
    const volid = extractVolid(raw, parts);
    const sizeText = parseSize(parts.size);
    const cdrom = !isUnused && kind === "qemu" &&
      (parts.media === "cdrom" || /(?:^|,)media=cdrom(?:,|$)/.test(raw) || volid === "none" || /:iso\//.test(volid) || /\.iso$/i.test(volid));
    const passthrough = volid.startsWith("/");
    let mount = "";
    if (key === "rootfs") mount = "/";
    else if (kind === "lxc" && key.startsWith("mp")) mount = String(parts.mp ?? "");
    else if (bus) mount = `${BUS_LABEL[bus[1]] ?? bus[1]} ${bus[2]}`;
    else if (key.startsWith("efidisk")) mount = "EFI disk";
    else if (key.startsWith("tpmstate")) mount = "TPM state";
    const item: DiskItem = {
      key, raw, parts, volid, storage: storageFromVolid(volid), sizeText,
      mount, cdrom, special: !!special, passthrough,
      resizable: !isUnused && !cdrom && !special && !passthrough && volid !== "none",
      movable: !isUnused && !cdrom && !passthrough && volid !== "none",
      detachable: !isUnused && key !== "rootfs",
      boot: boot.has(key),
      pending: pending.get(key) ?? null,
      flags: flags(parts),
    };
    (isUnused ? unused : active).push(item);
  }
  active.sort((a, b) => a.key.localeCompare(b.key, undefined, { numeric: true }));
  unused.sort((a, b) => a.key.localeCompare(b.key, undefined, { numeric: true }));
  return { active, unused };
}
function findField(fields: SchemaField[] | undefined, key: string): SchemaField | null {
  const exact = fields?.find((f) => f.key === key);
  if (exact) return exact;
  const prefix = key.replace(/\d+$/, "");
  return prefix !== key ? fields?.find((f) => f.key === prefix && f.indexed) ?? null : null;
}
function volumeKey(field: SchemaField | null, kind: "lxc" | "qemu"): string { return field?.default_part || (kind === "lxc" ? "volume" : "file"); }
function nextSlot(cfg: ConfigData, prefix: string, limit: number): string {
  for (let i = 0; i < limit; i++) {
    const key = `${prefix}${i}`;
    if (!(key in cfg.values) && !(key in cfg.parts)) return key;
  }
  return `${prefix}${limit}`;
}
function risksFrom(e: unknown): string[] | null {
  if (!(e instanceof ApiFailure)) return null;
  const risks = e.error.risks;
  return Array.isArray(risks) && risks.length > 0 && risks.every((v) => typeof v === "string") ? risks as string[] : null;
}
function changedError(e: unknown): boolean { return (e instanceof ApiFailure && e.error.code === "changed") || isStaleError(failText(e)); }
function cleanParts(values: Values): Record<string, string | number | boolean> {
  const out: Record<string, string | number | boolean> = {};
  for (const [key, value] of Object.entries(values)) {
    if (value === null || value === undefined || typeof value === "object") continue;
    if (typeof value === "string" && value.trim() === "") continue;
    out[key] = value;
  }
  return out;
}
function setNote(res: ConfigSetResult | undefined, fallback: string): string { return res?.message || fallback; }
function GrowForm({ g, disk, choices, close, onDone }: {
  g: GuestRef; disk: DiskItem; choices: Choices | null; close: () => void; onDone: (msg: string) => void;
}) {
  const [add, setAdd] = useState("10");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const num = Number(add);
  const store = readStorages(choices).find((s) => s.storage === disk.storage);
  const free = store ? freeBytesIn(store) : null;
  const tooBig = free !== null && Number.isFinite(num) && num > 0 && num * 1024 ** 3 > free;
  async function submit(e: Event) {
    e.preventDefault();
    if (!Number.isFinite(num) || num <= 0) {
      setError("Enter a number of GB greater than 0.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      await call("proxmox.resize", {
        host_id: g.hostId, node: g.node, kind: g.kind, vmid: g.vmid,
        disk: disk.key, add_gb: num,
      });
      close();
      onDone(`${disk.key} grew by ${num} GB.`);
    } catch (e) {
      setError(failText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form class="dk-form" onSubmit={(e) => void submit(e)}>
      <p class="dk-muted">Current size: {disk.sizeText || "unknown"}. This cannot be made smaller again.</p>
      <Field label="GB to add">
        <input inputMode="decimal" value={add} onInput={(e) => setAdd(e.currentTarget.value)} required autoFocus />
      </Field>
      {tooBig && <p class="px-warn">This asks for more than the free space on {disk.storage} ({bytes(free ?? 0)} free).</p>}
      <Status error={error} note="" />
      <div class="dk-actions">
        <button type="submit" class="dk-btn primary" disabled={busy || !Number.isFinite(num) || num <= 0}>
          {busy ? "Growing…" : "Grow"}
        </button>
        <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}
function OptionsForm({ g, disk, digest, field, choices, close, onDone, reload }: {
  g: GuestRef; disk: DiskItem; digest: string; field: SchemaField | null; choices: Choices | null;
  close: () => void; onDone: (msg: string) => void; reload: () => Promise<ConfigData | null>;
}) {
  const kind = g.kind === "qemu" ? "qemu" : "lxc";
  const volKey = volumeKey(field, kind);
  const isos = useMemo(() => disk.cdrom ? readIsos(choices) : [], [disk.cdrom, choices]);
  const fields = useMemo(
    () => (field?.parts ?? []).filter((p) => p.key !== volKey && p.key !== "size" && (!disk.cdrom || p.key !== "media")),
    [field, volKey, disk.cdrom],
  );
  const [currentDigest, setCurrentDigest] = useState(digest);
  const [iso, setIso] = useState(disk.volid || "none");
  const [values, setValues] = useState<Values>(() => {
    const out: Values = {};
    for (const [key, value] of Object.entries(disk.parts)) {
      if (key !== volKey && key !== "size" && (!disk.cdrom || key !== "media")) out[key] = value;
    }
    return out;
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [stale, setStale] = useState(false);
  const [risks, setRisks] = useState<string[] | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  async function reloadDigest() {
    const fresh = await reload();
    if (fresh) {
      setCurrentDigest(fresh.digest);
      setStale(false);
      setError("");
    }
  }
  async function submit(accept: string[]) {
    const errs = checkValues(fields, values);
    setFieldErrors(errs);
    if (Object.keys(errs).length) return;
    const payload: Record<string, string | number | boolean> = cleanParts(values);
    if (disk.cdrom) {
      payload[volKey] = iso || "none";
      payload.media = "cdrom";
    } else if (disk.volid) {
      payload[volKey] = disk.volid;
      if (disk.parts.size !== undefined) payload.size = disk.parts.size; // the whole value is written again
    }
    setBusy(true);
    setError("");
    setStale(false);
    try {
      const res = await call<ConfigSetResult>("proxmox.config_set", {
        host_id: g.hostId, node: g.node, kind: g.kind, vmid: g.vmid,
        digest: currentDigest, set: { [disk.key]: payload }, remove: [], accept,
      });
      close();
      onDone(setNote(res, `Saved options for ${disk.key}.`));
    } catch (e) {
      const found = risksFrom(e);
      if (found) setRisks(found);
      else if (changedError(e)) {
        setStale(true);
        setError("This guest was changed somewhere else, so nothing was saved. Reload to read the newest version, then save again.");
      } else setError(failText(e));
    } finally {
      setBusy(false);
    }
  }
  const extraIso = disk.volid && disk.volid !== "none" && !isos.some((i) => i.volid === disk.volid)
    ? [{ volid: disk.volid, name: disk.volid.split("/").pop() || disk.volid }, ...isos]
    : isos;
  return (
    <>
      <form class="dk-form" onSubmit={(e) => (e.preventDefault(), void submit([]))}>
        {disk.cdrom ? (
          <Field label="System image (ISO)">
            <select value={iso} onChange={(e) => setIso(e.currentTarget.value)} disabled={busy}>
              <option value="none">None (empty drive)</option>
              {extraIso.map((i) => <option key={i.volid} value={i.volid}>{i.name}</option>)}
            </select>
          </Field>
        ) : <p class="dk-muted">Volume: <span class="px-mono">{disk.volid || "none"}</span></p>}
        {fields.length ? <SchemaForm fields={fields} values={values} onChange={setValues} choices={choices} errors={fieldErrors} disabled={busy} />
          : !disk.cdrom && <p class="dk-muted">No editable options were reported for {disk.key}.</p>}
        <Status error={error} note="" />
        {stale && <div class="px-actions"><button type="button" class="dk-btn" disabled={busy} onClick={() => void reloadDigest()}>Reload version</button></div>}
        <div class="dk-actions">
          <button type="submit" class="dk-btn primary" disabled={busy || (!disk.cdrom && !fields.length)}>
            {busy ? "Saving…" : "Save"}
          </button>
          <button type="button" class="dk-btn" disabled={busy} onClick={close}>{disk.cdrom || fields.length ? "Cancel" : "Close"}</button>
        </div>
      </form>
      {risks && <RiskWindow risks={risks} onAccept={(accepted) => (setRisks(null), void submit(accepted))} onClose={() => setRisks(null)} />}
    </>
  );
}
function AddDiskForm({ g, cfg, schemaFields, choices, close, onDone, reload }: {
  g: GuestRef; cfg: ConfigData; schemaFields: SchemaField[] | undefined; choices: Choices | null;
  close: () => void; onDone: (msg: string) => void; reload: () => Promise<ConfigData | null>;
}) {
  const kind = g.kind === "qemu" ? "qemu" : "lxc";
  const stores = useMemo(() => storagesFor(choices, kind === "lxc" ? "rootdir" : "images"), [choices, kind]);
  const isos = useMemo(() => readIsos(choices), [choices]);
  const [current, setCurrent] = useState(cfg);
  const [mode, setMode] = useState<"volume" | "bind" | "cdrom">("volume");
  const [storage, setStorage] = useState(stores[0]?.storage ?? "");
  const [size, setSize] = useState(kind === "lxc" ? "10" : "32");
  const [mount, setMount] = useState("/mnt/data");
  const [hostPath, setHostPath] = useState("");
  const [iso, setIso] = useState(isos[0]?.volid ?? "none");
  const [bus, setBus] = useState("scsi");
  const [slot, setSlot] = useState(kind === "lxc" ? nextSlot(cfg, "mp", 256) : nextSlot(cfg, "scsi", 31));
  const [slotEdited, setSlotEdited] = useState(false);
  const [extra, setExtra] = useState<Values>({});
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [stale, setStale] = useState(false);
  const [risks, setRisks] = useState<string[] | null>(null);
  useEffect(() => { if (!storage && stores[0]) setStorage(stores[0].storage); }, [stores, storage]);
  function changeMode(next: "volume" | "bind" | "cdrom") {
    setMode(next);
    if (kind === "qemu" && !slotEdited) {
      const nextBus = next === "cdrom" ? "ide" : bus;
      setSlot(nextSlot(current, nextBus, BUS_LIMIT[nextBus] ?? 4));
    }
  }
  function changeBus(next: string) {
    setBus(next);
    if (!slotEdited) setSlot(nextSlot(current, next, BUS_LIMIT[next] ?? 4));
  }
  async function reloadCfg() {
    const fresh = await reload();
    if (fresh) {
      setCurrent(fresh);
      setStale(false);
      setError("");
    }
  }
  const target = findField(schemaFields, slot);
  const volKey = volumeKey(target, kind);
  const extraFields = useMemo(
    () => (target?.parts ?? []).filter((p) => p.key !== volKey && p.key !== "size" && p.key !== "mp" && p.key !== "media"),
    [target, volKey],
  );
  const chosen = stores.find((s) => s.storage === storage);
  const free = chosen ? freeBytesIn(chosen) : null;
  const gb = Number(size);
  const tooBig = mode === "volume" && free !== null && Number.isFinite(gb) && gb > 0 && gb * 1024 ** 3 > free;
  async function submit(accept: string[]) {
    setError("");
    setStale(false);
    const key = slot.trim();
    if (!key) return setError("Choose a disk slot.");
    if (key in current.values || key in current.parts) return setError(`${key} is already in use. Choose another slot.`);
    const parts: Record<string, string | number | boolean> = cleanParts(extra);
    if (mode === "volume") {
      if (!storage.trim()) return setError("Choose a storage.");
      if (!Number.isFinite(gb) || gb <= 0) return setError("Enter a disk size in GB greater than 0.");
      parts[volKey] = `${storage.trim()}:${gb}`;
      if (kind === "lxc") {
        if (!mount.trim().startsWith("/")) return setError("Enter a mount path starting with / (for example /mnt/data).");
        parts.mp = mount.trim();
      }
    } else if (mode === "bind") {
      if (!hostPath.trim().startsWith("/")) return setError("Enter a host folder starting with /.");
      if (!mount.trim().startsWith("/")) return setError("Enter a mount path starting with /.");
      parts[volKey] = hostPath.trim();
      parts.mp = mount.trim();
    } else {
      parts[volKey] = iso || "none";
      parts.media = "cdrom";
    }
    if (mode !== "cdrom") {
      const errs = checkValues(extraFields, extra);
      setFieldErrors(errs);
      if (Object.keys(errs).length) return;
    }
    setBusy(true);
    try {
      const res = await call<ConfigSetResult>("proxmox.config_set", {
        host_id: g.hostId, node: g.node, kind: g.kind, vmid: g.vmid,
        digest: current.digest, set: { [key]: parts }, remove: [], accept,
      });
      close();
      onDone(setNote(res, `Added ${key}.`));
    } catch (e) {
      const found = risksFrom(e);
      if (found) setRisks(found);
      else if (changedError(e)) {
        setStale(true);
        setError("This guest was changed somewhere else, so nothing was saved. Reload to read the newest version, then try again.");
      } else setError(failText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <form class="dk-form" onSubmit={(e) => (e.preventDefault(), void submit([]))}>
        <div class="px-seg" role="group" aria-label="Disk type">
          <button type="button" class={mode === "volume" ? "on" : ""} aria-pressed={mode === "volume"} onClick={() => changeMode("volume")}>
            {kind === "lxc" ? "New mount disk" : "New disk"}
          </button>
          {kind === "lxc"
            ? <button type="button" class={mode === "bind" ? "on" : ""} aria-pressed={mode === "bind"} onClick={() => changeMode("bind")}>Bind mount</button>
            : <button type="button" class={mode === "cdrom" ? "on" : ""} aria-pressed={mode === "cdrom"} onClick={() => changeMode("cdrom")}>CD/DVD drive</button>}
        </div>
        {mode === "volume" && (
          <>
            <div class="px-formgrid">
              <Field label="Storage">
                {stores.length
                  ? <select value={storage} onChange={(e) => setStorage(e.currentTarget.value)} required>{stores.map((s) => {
                      const left = freeBytesIn(s);
                      return <option key={s.storage} value={s.storage}>{left !== null ? `${s.storage} (${bytes(left)} free)` : s.storage}</option>;
                    })}</select>
                  : <input value={storage} onInput={(e) => setStorage(e.currentTarget.value)} placeholder="local-lvm" spellcheck={false} required />}
              </Field>
              <Field label="Size (GB)"><input inputMode="decimal" value={size} onInput={(e) => setSize(e.currentTarget.value)} required /></Field>
              {kind === "lxc" && <Field label="Mount path" wide><input value={mount} onInput={(e) => setMount(e.currentTarget.value)} placeholder="/mnt/data" spellcheck={false} required /></Field>}
            </div>
            {tooBig && <p class="px-warn">The disk is bigger than the free space on {storage} ({bytes(free ?? 0)} free).</p>}
          </>
        )}
        {mode === "bind" && (
          <>
            <p class="dk-muted">A bind mount shares a folder from the Proxmox server. Snapshots may not work with it.</p>
            <div class="px-formgrid">
              <Field label="Server folder" wide><input value={hostPath} onInput={(e) => setHostPath(e.currentTarget.value)} placeholder="/srv/data" spellcheck={false} required /></Field>
              <Field label="Mount path inside container" wide><input value={mount} onInput={(e) => setMount(e.currentTarget.value)} placeholder="/mnt/data" spellcheck={false} required /></Field>
            </div>
          </>
        )}
        {mode === "cdrom" && (
          <Field label="System image (ISO)">
            <select value={iso} onChange={(e) => setIso(e.currentTarget.value)}>
              <option value="none">None (empty drive)</option>
              {isos.map((i) => <option key={i.volid} value={i.volid}>{i.name}</option>)}
            </select>
          </Field>
        )}
        <details class="px-more">
          <summary>More options</summary>
          <div class="px-formgrid">
            {kind === "qemu" && mode === "volume" && (
              <Field label="Bus">
                <select value={bus} onChange={(e) => changeBus(e.currentTarget.value)}>
                  <option value="scsi">SCSI</option><option value="virtio">VirtIO</option><option value="sata">SATA</option><option value="ide">IDE</option>
                </select>
              </Field>
            )}
            <Field label="Slot"><input value={slot} onInput={(e) => (setSlotEdited(true), setSlot(e.currentTarget.value))} spellcheck={false} required /></Field>
          </div>
          {mode !== "cdrom" && extraFields.length > 0 && (
            <SchemaForm fields={extraFields} values={extra} onChange={setExtra} choices={choices} errors={fieldErrors} disabled={busy} />
          )}
        </details>
        <Status error={error} note="" />
        {stale && <div class="px-actions"><button type="button" class="dk-btn" disabled={busy} onClick={() => void reloadCfg()}>Reload version</button></div>}
        <div class="dk-actions">
          <button type="submit" class="dk-btn primary" disabled={busy}>{busy ? "Adding…" : "Add"}</button>
          <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
        </div>
      </form>
      {risks && <RiskWindow risks={risks} onAccept={(accepted) => (setRisks(null), void submit(accepted))} onClose={() => setRisks(null)} />}
    </>
  );
}
function AttachForm({ g, cfg, disk, schemaFields, close, onDone, reload }: {
  g: GuestRef; cfg: ConfigData; disk: DiskItem; schemaFields: SchemaField[] | undefined;
  close: () => void; onDone: (msg: string) => void; reload: () => Promise<ConfigData | null>;
}) {
  const kind = g.kind === "qemu" ? "qemu" : "lxc";
  const [current, setCurrent] = useState(cfg);
  const [bus, setBus] = useState("scsi");
  const [slot, setSlot] = useState(kind === "lxc" ? nextSlot(cfg, "mp", 256) : nextSlot(cfg, "scsi", 31));
  const [slotEdited, setSlotEdited] = useState(false);
  const [mount, setMount] = useState("/mnt/data");
  const [backup, setBackup] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [stale, setStale] = useState(false);
  const [risks, setRisks] = useState<string[] | null>(null);
  function changeBus(next: string) {
    setBus(next);
    if (!slotEdited) setSlot(nextSlot(current, next, BUS_LIMIT[next] ?? 4));
  }
  async function reloadCfg() {
    const fresh = await reload();
    if (fresh) {
      setCurrent(fresh);
      setStale(false);
      setError("");
    }
  }
  async function submit(accept: string[]) {
    const key = slot.trim();
    if (!key) return setError("Choose a slot.");
    if (key in current.values || key in current.parts) return setError(`${key} is already in use. Choose another slot.`);
    if (kind === "lxc" && !mount.trim().startsWith("/")) return setError("Enter a mount path starting with /.");
    const volKey = volumeKey(findField(schemaFields, key), kind);
    const payload: Record<string, string | number | boolean> = { [volKey]: disk.volid, backup: backup ? 1 : 0 };
    if (kind === "lxc") payload.mp = mount.trim();
    setBusy(true);
    setError("");
    setStale(false);
    try {
      const res = await call<ConfigSetResult>("proxmox.config_set", {
        host_id: g.hostId, node: g.node, kind: g.kind, vmid: g.vmid,
        digest: current.digest, set: { [key]: payload }, remove: [], accept,
      });
      close();
      onDone(setNote(res, `Attached ${disk.volid} as ${key}.`));
    } catch (e) {
      const found = risksFrom(e);
      if (found) setRisks(found);
      else if (changedError(e)) {
        setStale(true);
        setError("This guest was changed somewhere else, so nothing was saved. Reload to read the newest version, then try again.");
      } else setError(failText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <form class="dk-form" onSubmit={(e) => (e.preventDefault(), void submit([]))}>
        <p class="dk-muted">Volume: <span class="px-mono">{disk.volid}</span>{disk.sizeText ? ` (${disk.sizeText})` : ""}</p>
        <div class="px-formgrid">
          {kind === "qemu" && (
            <Field label="Bus">
              <select value={bus} onChange={(e) => changeBus(e.currentTarget.value)}>
                <option value="scsi">SCSI</option><option value="virtio">VirtIO</option><option value="sata">SATA</option><option value="ide">IDE</option>
              </select>
            </Field>
          )}
          <Field label="Slot"><input value={slot} onInput={(e) => (setSlotEdited(true), setSlot(e.currentTarget.value))} spellcheck={false} required /></Field>
          {kind === "lxc" && <Field label="Mount path" wide><input value={mount} onInput={(e) => setMount(e.currentTarget.value)} placeholder="/mnt/data" spellcheck={false} required /></Field>}
        </div>
        <div class="px-checks"><Check checked={backup} onChange={setBackup}>Include in backups</Check></div>
        <p class="dk-muted">Open Options after attaching to change more settings.</p>
        <Status error={error} note="" />
        {stale && <div class="px-actions"><button type="button" class="dk-btn" disabled={busy} onClick={() => void reloadCfg()}>Reload version</button></div>}
        <div class="dk-actions">
          <button type="submit" class="dk-btn primary" disabled={busy}>{busy ? "Attaching…" : "Attach"}</button>
          <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
        </div>
      </form>
      {risks && <RiskWindow risks={risks} onAccept={(accepted) => (setRisks(null), void submit(accepted))} onClose={() => setRisks(null)} />}
    </>
  );
}
export type GuestDisksProps = {
  hostId: string; node: string; kind: "lxc" | "qemu"; vmid: number; name: string; onChanged?: () => void; hostName?: string; status?: string; thisServer?: boolean; blockers?: string[]; backupStorages?: string[]; job?: GuestRef["job"]; keepHost?: string;
};
export function GuestDisks({
  hostId, node, kind, vmid, name, onChanged, hostName, status, thisServer, blockers, backupStorages, job, keepHost,
}: GuestDisksProps) {
  const [cfg, setCfg] = useState<ConfigData | null>(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const { schema, error: schemaError, reload: reloadSchema } = useSchema(hostId, kind);
  const { choices, error: choicesError, reload: reloadChoices } = useChoices(hostId, node);
  const guest = useMemo<GuestRef>(() => ({
    hostId, hostName: hostName || hostId, node, kind, vmid, name, status: status ?? "", thisServer: !!thisServer, blockers: blockers ?? [],
    backupStorages: backupStorages ?? [], job: job ?? null, keepHost,
  }), [hostId, hostName, node, kind, vmid, name, status, thisServer, blockers, backupStorages, job, keepHost]);
  async function loadConfig(): Promise<ConfigData | null> {
    if (!hostId || !node) return null;
    try {
      const r = await read<ConfigData>("proxmox.config", { host_id: hostId, node, kind, vmid });
      setCfg(r);
      setError("");
      return r;
    } catch (e) {
      setError(failText(e));
      return null;
    }
  }
  useEffect(() => {
    setCfg(null);
    setError("");
    setNote("");
    void loadConfig();
  }, [hostId, node, kind, vmid]);
  async function reloadAll(message?: string) {
    if (message !== undefined) setNote(message);
    await loadConfig();
    onChanged?.();
  }
  const parsed = useMemo(() => cfg ? parseDisks(cfg, kind) : { active: [], unused: [] }, [cfg, kind]);
  function openAdd() {
    if (!cfg) return;
    void ask<void>(kind === "lxc" ? "Add mount disk" : "Add disk", (close) =>
      <AddDiskForm g={guest} cfg={cfg} schemaFields={schema?.config} choices={choices} close={() => close()} onDone={(msg) => void reloadAll(msg)} reload={() => loadConfig()} />, true);
  }
  function openGrow(disk: DiskItem) {
    void ask<void>(`Grow ${disk.key}`, (close) =>
      <GrowForm g={guest} disk={disk} choices={choices} close={() => close()} onDone={(msg) => void reloadAll(msg)} />);
  }
  function openOptions(disk: DiskItem) {
    if (!cfg) return;
    void ask<void>(`Options for ${disk.key}`, (close) =>
      <OptionsForm g={guest} disk={disk} digest={cfg.digest} field={findField(schema?.config, disk.key)} choices={choices}
        close={() => close()} onDone={(msg) => void reloadAll(msg)} reload={() => loadConfig()} />, true);
  }
  function openAttach(disk: DiskItem) {
    if (!cfg) return;
    void ask<void>(`Attach ${disk.key}`, (close) =>
      <AttachForm g={guest} cfg={cfg} disk={disk} schemaFields={schema?.config} close={() => close()}
        onDone={(msg) => void reloadAll(msg)} reload={() => loadConfig()} />, true);
  }
  return (
    <section class="px-gd" aria-label="Disks and mounts">
      <div class="px-gd-head">
        <h2 class="ph-section">{kind === "lxc" ? "Disks and mounts" : "Disks"}</h2>
        <button type="button" class="dk-btn" disabled={!cfg} onClick={openAdd}>+ Add disk</button>
      </div>
      <Status error={error} note={note} />
      {schemaError && <p class="px-warn" role="status">Disk option descriptions could not be read: {schemaError} <button type="button" class="dk-link" onClick={reloadSchema}>Try again</button></p>}
      {choicesError && <p class="px-warn" role="status">Storage lists could not be read: {choicesError} <button type="button" class="dk-link" onClick={reloadChoices}>Try again</button></p>}
      {!cfg && !error && <Wait what="disks" />}
      {!cfg && error && <div><button type="button" class="dk-link" onClick={() => void loadConfig()}>Try again</button></div>}
      {cfg && (
        <>
          {parsed.active.length === 0
            ? <p class="dk-muted">No disks or mounts.</p>
            : <ul class="px-gd-list">{parsed.active.map((disk) => {
                const running = guest.status === "running";
                return (
                  <li class="px-gd-row" key={disk.key}>
                    <div class="px-gd-main">
                      <div class="px-gd-title">
                        <span class="px-gd-key">{disk.key}</span>
                        <span class="px-gd-size">{disk.cdrom ? "CD/DVD" : disk.sizeText || "—"}</span>
                        {disk.mount && <span class="px-gd-mount">{kind === "lxc" ? `at ${disk.mount}` : disk.mount}</span>}
                        {disk.boot && <span class="px-gd-badge">boot</span>}
                        {disk.pending && <span class="px-gd-badge warn">{disk.pending.removed ? "removed after restart" : "after restart"}</span>}
                      </div>
                      <div class="px-gd-meta">{disk.storage && <span>Storage: {disk.storage}</span>}<span class="px-gd-vol">{disk.passthrough ? `Host path: ${disk.volid}` : disk.volid || "none"}</span></div>
                      {disk.flags.length > 0 && <div class="px-gd-opts">{disk.flags.join(" · ")}</div>}
                    </div>
                    <div class="px-gd-acts">
                      {disk.resizable && <button type="button" class="dk-btn" onClick={() => openGrow(disk)}>Grow</button>}
                      {!disk.special && <button type="button" class="dk-btn" onClick={() => openOptions(disk)}>Options</button>}
                      {disk.movable && <button type="button" class="dk-btn" disabled={running && guest.kind === "lxc"} title={running && guest.kind === "lxc" ? "Stop the container before moving this disk" : undefined} onClick={() => openMoveVolume(guest, disk.key, (msg) => void reloadAll(msg))}>Move</button>}
                      {disk.detachable && <button type="button" class="dk-btn" disabled={running || disk.boot} title={running ? "Stop the guest before detaching this disk" : disk.boot ? "The boot disk cannot be detached" : ""} onClick={() => openRemoveVolume(guest, disk.key, (msg) => void reloadAll(msg))}>Detach</button>}
                    </div>
                  </li>
                );
              })}</ul>}
          {parsed.unused.length > 0 && (
            <div class="px-gd-sub">
              <h3>Unused disks</h3>
              <ul class="px-gd-list">{parsed.unused.map((disk) => (
                <li class="px-gd-row" key={disk.key}>
                  <div class="px-gd-main">
                    <div class="px-gd-title"><span class="px-gd-key">{disk.key}</span>{disk.sizeText && <span class="px-gd-size">{disk.sizeText}</span>}<span class="px-gd-badge">not attached</span></div>
                    <div class="px-gd-meta">{disk.storage && <span>Storage: {disk.storage}</span>}<span class="px-gd-vol">{disk.volid || disk.raw}</span></div>
                  </div>
                  <div class="px-gd-acts">
                    <button type="button" class="dk-btn" disabled={guest.status === "running"} title={guest.status === "running" ? "Stop the guest before attaching this disk" : ""} onClick={() => openAttach(disk)}>Attach</button>
                    <button type="button" class="dk-btn danger" onClick={() => openRemoveVolume(guest, disk.key, (msg) => void reloadAll(msg))}>Delete</button>
                  </div>
                </li>
              ))}</ul>
            </div>
          )}
        </>
      )}
    </section>
  );
}
