// Browser-only KeePass cryptography for the Vault tab.
// - .kdbx containers use KDBX 4 with Argon2id (64 MiB, 3 iterations, 1 lane) via hash-wasm.
// - No master password, derived key, or password hash is ever stored in browser storage.
import * as kdbxweb from "kdbxweb";
import { argon2d, argon2id } from "hash-wasm";
import type {
  KdfInfo,
  VaultAttachment,
  VaultCustomField,
  VaultEntry,
  VaultEntryHistoryItem,
  VaultGroup,
  VaultSnapshot,
} from "./types";

export const STRONG_ARGON2_MEMORY_BYTES = 64 * 1024 * 1024; // 64 MiB
export const STRONG_ARGON2_ITERATIONS = 3;
export const STRONG_ARGON2_PARALLELISM = 1;
export const STRONG_ARGON2_VERSION = 0x13;
export const EXPORT_PBKDF2_ITERS = 600_000;

let argon2Ready = false;

export function initArgon2(): void {
  if (argon2Ready) return;
  kdbxweb.CryptoEngine.setArgon2Impl(
    async (
      password: ArrayBuffer,
      salt: ArrayBuffer,
      memory: number,
      iterations: number,
      length: number,
      parallelism: number,
      type: number,
    ): Promise<ArrayBuffer> => {
      const fn = type === 0 ? argon2d : argon2id;
      const out = await fn({
        password: new Uint8Array(password),
        salt: new Uint8Array(salt),
        memorySize: memory,
        iterations,
        parallelism,
        hashLength: length,
        outputType: "binary",
      });
      return out.slice().buffer;
    },
  );
  argon2Ready = true;
}

export function applyStrongKdf(db: kdbxweb.Kdbx): void {
  db.setVersion(4);
  db.header.versionMinor = 1; // Enables native PreviousParentGroup for entries & folders in KeePass 4.1
  db.setKdf(kdbxweb.Consts.KdfId.Argon2id);
  const p = db.header.kdfParameters;
  if (!p) return;
  p.set("M", kdbxweb.VarDictionary.ValueType.UInt64, new kdbxweb.Int64(STRONG_ARGON2_MEMORY_BYTES));
  p.set("I", kdbxweb.VarDictionary.ValueType.UInt64, new kdbxweb.Int64(STRONG_ARGON2_ITERATIONS));
  p.set("P", kdbxweb.VarDictionary.ValueType.UInt32, STRONG_ARGON2_PARALLELISM);
  p.set("V", kdbxweb.VarDictionary.ValueType.UInt32, STRONG_ARGON2_VERSION);
}

function int64ToNumber(v: unknown): number {
  if (typeof v === "number") return v;
  if (v && typeof (v as { valueOf?: () => number }).valueOf === "function") {
    const n = Number((v as { valueOf: () => number }).valueOf());
    if (Number.isFinite(n)) return n;
  }
  return 0;
}

export function inspectKdf(db: kdbxweb.Kdbx): KdfInfo {
  const p = db.header.kdfParameters;
  if (!p) {
    return { alg: "AES-KDF", memoryMiB: 0, iterations: db.header.keyEncryptionRounds ?? 0, parallelism: 1, isWeak: true };
  }
  const uuidRaw = p.get("$UUID");
  const uuidB64 =
    uuidRaw instanceof Uint8Array
      ? bytesToB64(uuidRaw)
      : uuidRaw instanceof ArrayBuffer
        ? bytesToB64(new Uint8Array(uuidRaw))
        : "";
  if (uuidB64 === kdbxweb.Consts.KdfId.Argon2id || uuidB64 === kdbxweb.Consts.KdfId.Argon2d) {
    const alg = uuidB64 === kdbxweb.Consts.KdfId.Argon2id ? "Argon2id" : "Argon2d";
    const memBytes = int64ToNumber(p.get("M"));
    const memoryMiB = Math.round(memBytes / (1024 * 1024));
    const iterations = int64ToNumber(p.get("I"));
    const parallelism = Number(p.get("P") ?? 1) || 1;
    const isWeak = alg !== "Argon2id" || memBytes < STRONG_ARGON2_MEMORY_BYTES || iterations < STRONG_ARGON2_ITERATIONS;
    return { alg, memoryMiB, iterations, parallelism, isWeak };
  }
  if (uuidB64 === kdbxweb.Consts.KdfId.Aes) {
    return { alg: "AES-KDF", memoryMiB: 0, iterations: int64ToNumber(p.get("R")), parallelism: 1, isWeak: true };
  }
  return { alg: "Unknown", memoryMiB: 0, iterations: 0, parallelism: 1, isWeak: true };
}

export function bytesToB64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

export function b64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const bin = atob(b64);
  const buf = new ArrayBuffer(bin.length);
  const out = new Uint8Array(buf);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function makeCredentials(password: string, keyfile?: Uint8Array | null): kdbxweb.Credentials {
  // A keyfile alone means no password at all: KeePass treats an empty password as something else.
  const pw = password || !keyfile?.length ? kdbxweb.ProtectedValue.fromString(password) : null;
  if (keyfile && keyfile.length > 0) {
    return new kdbxweb.Credentials(pw, keyfile.slice().buffer);
  }
  return new kdbxweb.Credentials(pw);
}

export function friendlyKdbxError(e: unknown): string {
  if (e && typeof e === "object") {
    const code = (e as { code?: string }).code;
    if (code === "InvalidKey") return "Wrong master password or keyfile.";
    if (code === "BadSignature" || code === "FileCorrupt" || code === "InvalidVersion") {
      return "This file is damaged or not a valid KeePass (.kdbx) file.";
    }
    if (code === "Unsupported") return "This KeePass file uses an unsupported feature or version.";
  }
  const msg = e instanceof Error ? e.message : String(e);
  if (/InvalidKey/i.test(msg)) return "Wrong master password or keyfile.";
  if (/BadSignature|FileCorrupt/i.test(msg)) return "This file is damaged or not a valid KeePass (.kdbx) file.";
  return msg || "Could not open this vault.";
}

export async function createVaultDb(
  name: string,
  password: string,
  keyfile?: Uint8Array | null,
): Promise<kdbxweb.Kdbx> {
  initArgon2();
  const creds = makeCredentials(password, keyfile);
  const db = kdbxweb.Kdbx.create(creds, name || "OpsDesk Vault");
  applyStrongKdf(db);
  const root = db.getDefaultGroup();
  for (const folder of ["Servers", "Apps", "Network", "Personal"]) {
    db.createGroup(root, folder);
  }
  db.createRecycleBin();
  return db;
}

export async function openVaultDb(
  data: ArrayBuffer,
  password: string,
  keyfile?: Uint8Array | null,
): Promise<kdbxweb.Kdbx> {
  initArgon2();
  const creds = makeCredentials(password, keyfile);
  try {
    return await kdbxweb.Kdbx.load(data, creds);
  } catch (e) {
    if (!password && keyfile?.length && (e as { code?: string })?.code === "InvalidKey") {
      // Vaults OpsDesk made earlier with only a keyfile were saved with an empty password as well.
      const empty = new kdbxweb.Credentials(kdbxweb.ProtectedValue.fromString(""), keyfile.slice().buffer);
      try {
        return await kdbxweb.Kdbx.load(data, empty);
      } catch {
        /* the first error says what is wrong */
      }
    }
    throw new Error(friendlyKdbxError(e));
  }
}

export async function saveVaultDb(db: kdbxweb.Kdbx): Promise<ArrayBuffer> {
  initArgon2();
  // Format 4.0 cannot store the folder something was deleted from; 4.1 can.
  if (db.header.versionMajor === 4 && db.header.versionMinor < 1) db.header.versionMinor = 1;
  return db.save();
}

export async function verifyPasswordAgainstDb(
  db: kdbxweb.Kdbx,
  password: string,
  keyfile?: Uint8Array | null,
): Promise<boolean> {
  if (!password && (!keyfile || keyfile.length === 0)) return false;
  try {
    const buf = await saveVaultDb(db);
    await openVaultDb(buf, password, keyfile);
    return true;
  } catch {
    return false;
  }
}

export async function changeCredentialsInDb(
  db: kdbxweb.Kdbx,
  newPassword: string,
  newKeyfile?: Uint8Array | null,
): Promise<void> {
  if (!newPassword && (!newKeyfile || newKeyfile.length === 0)) {
    throw new Error("A vault needs a master password, a keyfile, or both.");
  }
  const creds = makeCredentials(newPassword, newKeyfile);
  await creds.ready;
  db.credentials = creds;
  db.meta.keyChanged = new Date();
  applyStrongKdf(db);
}

function readField(entry: kdbxweb.KdbxEntry, key: string): string {
  const val = entry.fields.get(key);
  if (!val) return "";
  if (val instanceof kdbxweb.ProtectedValue) return val.getText();
  return String(val);
}

function readTags(entry: kdbxweb.KdbxEntry): string[] {
  const raw = entry.tags;
  return Array.isArray(raw) ? raw.filter((t) => typeof t === "string" && t.length > 0) : [];
}

function binaryBytes(bin: unknown): Uint8Array | null {
  if (!bin) return null;
  if (bin instanceof kdbxweb.ProtectedValue) {
    return bin.getBinary();
  }
  if (bin instanceof Uint8Array) return bin;
  if (bin instanceof ArrayBuffer) return new Uint8Array(bin);
  if (typeof bin === "object") {
    const v = (bin as { value?: unknown }).value;
    if (v instanceof Uint8Array) return v;
    if (v instanceof ArrayBuffer) return new Uint8Array(v);
    if (v instanceof kdbxweb.ProtectedValue) return v.getBinary();
  }
  return null;
}

export const STANDARD_FIELDS = new Set(["Title", "UserName", "Password", "URL", "Notes", "otp", "TOTP", "TimeOtp-Secret-Base32"]);

type EntryFieldsSnapshot = {
  title: string;
  username: string;
  password: string;
  url: string;
  totp: string;
  totpField: string;
  notes: string;
  tags: string[];
  customFields: VaultCustomField[];
  expiresAt: string | null;
  favorite: boolean;
  attachments: VaultAttachment[];
};

function readEntryFields(e: kdbxweb.KdbxEntry): EntryFieldsSnapshot {
  const customFields: VaultCustomField[] = [];
  let totpField = "otp";
  let totp = readField(e, "otp");
  if (!totp) {
    totp = readField(e, "TimeOtp-Secret-Base32");
    if (totp) totpField = "TimeOtp-Secret-Base32";
  }
  if (!totp) {
    totp = readField(e, "TOTP");
    if (totp) totpField = "TOTP";
  }
  for (const [k, v] of e.fields.entries()) {
    if (STANDARD_FIELDS.has(k)) continue;
    const isProt = v instanceof kdbxweb.ProtectedValue;
    const text = isProt ? v.getText() : String(v ?? "");
    customFields.push({ name: k, value: text, protected: isProt });
  }
  customFields.sort((a, b) => a.name.localeCompare(b.name));
  const tags = readTags(e);
  const favorite = tags.some((t) => t.toLowerCase() === "favorite");
  const attachments: VaultAttachment[] = Array.from(e.binaries.entries())
    .map(([name, bin]) => {
      const bytes = binaryBytes(bin);
      return { name, size: bytes ? bytes.byteLength : 0 };
    })
    .sort((a, b) => a.name.localeCompare(b.name));
  return {
    title: readField(e, "Title") || "(Untitled)",
    username: readField(e, "UserName"),
    password: readField(e, "Password"),
    url: readField(e, "URL"),
    totp,
    totpField,
    notes: readField(e, "Notes"),
    tags,
    customFields,
    expiresAt: e.times.expires && e.times.expiryTime ? e.times.expiryTime.toISOString() : null,
    favorite,
    attachments,
  };
}

function normTags(tags: string[]): string {
  return tags
    .map((t) => t.trim())
    .filter((t) => t && t.toLowerCase() !== "favorite")
    .sort()
    .join("\0");
}

function diffFieldNames(older: EntryFieldsSnapshot, newer: EntryFieldsSnapshot): string[] {
  const changed: string[] = [];
  if (older.title !== newer.title) changed.push("Title");
  if (older.username !== newer.username) changed.push("Username");
  if (older.password !== newer.password) changed.push("Password");
  if (older.url !== newer.url) changed.push("Website");
  if (older.totp !== newer.totp) changed.push("One-time code");
  if (older.notes !== newer.notes) changed.push("Notes");
  if (normTags(older.tags) !== normTags(newer.tags)) changed.push("Tags");
  if (older.favorite !== newer.favorite) changed.push("Favorite");
  if ((older.expiresAt ?? "").slice(0, 10) !== (newer.expiresAt ?? "").slice(0, 10)) changed.push("Expiry");
  const oCf = JSON.stringify(older.customFields);
  const nCf = JSON.stringify(newer.customFields);
  if (oCf !== nCf) changed.push("Custom fields");
  const oAtt = JSON.stringify(older.attachments);
  const nAtt = JSON.stringify(newer.attachments);
  if (oAtt !== nAtt) changed.push("Attachments");
  return changed;
}

function sameAttachments(a: kdbxweb.KdbxEntry, b: kdbxweb.KdbxEntry): boolean {
  if (a.binaries.size !== b.binaries.size) return false;
  for (const [name, bin] of a.binaries.entries()) {
    const x = binaryBytes(bin);
    const y = binaryBytes(b.binaries.get(name));
    if (!x || !y || x.byteLength !== y.byteLength || x.some((v, i) => v !== y[i])) return false;
  }
  return true;
}

function estimateEntrySizeBytes(e: kdbxweb.KdbxEntry): number {
  let bytes = 64;
  for (const [k, v] of e.fields.entries()) {
    bytes += k.length * 2;
    bytes += (v instanceof kdbxweb.ProtectedValue ? v.getText() : String(v ?? "")).length * 2;
  }
  for (const [name, bin] of e.binaries.entries()) {
    bytes += name.length * 2 + (binaryBytes(bin)?.byteLength ?? 0);
  }
  return bytes;
}

export function enforceHistoryLimits(db: kdbxweb.Kdbx, entry: kdbxweb.KdbxEntry): void {
  const maxItems = typeof db.meta.historyMaxItems === "number" ? db.meta.historyMaxItems : -1;
  const maxSize = typeof db.meta.historyMaxSize === "number" ? db.meta.historyMaxSize : -1;
  if (maxItems >= 0) {
    while (entry.history.length > maxItems) {
      entry.removeHistory(0, 1);
    }
  }
  if (maxSize >= 0) {
    let total = entry.history.reduce((sum, h) => sum + estimateEntrySizeBytes(h), 0);
    while (entry.history.length > 0 && total > maxSize) {
      total -= estimateEntrySizeBytes(entry.history[0]);
      entry.removeHistory(0, 1);
    }
  }
  db.cleanup({ historyRules: true });
}

export function recycleBinGroup(db: kdbxweb.Kdbx): kdbxweb.KdbxGroup | null {
  if (db.meta.recycleBinEnabled === false || !db.meta.recycleBinUuid) return null;
  try {
    return db.getGroup(db.meta.recycleBinUuid) ?? null;
  } catch {
    return null;
  }
}

/** The Recycle Bin, made now if this vault uses one but has none yet (KeePass makes it on the first delete). */
function recycleBinForDelete(db: kdbxweb.Kdbx): kdbxweb.KdbxGroup | null {
  if (db.meta.recycleBinEnabled === false) return null;
  const bin = recycleBinGroup(db);
  if (bin) return bin;
  db.createRecycleBin();
  return recycleBinGroup(db);
}

export function extractSnapshot(db: kdbxweb.Kdbx): VaultSnapshot {
  const root = db.getDefaultGroup();
  const recycleBinEnabled = db.meta.recycleBinEnabled !== false;
  const recycleBin = recycleBinEnabled && db.meta.recycleBinUuid
    ? (() => {
        try {
          return db.getGroup(db.meta.recycleBinUuid) ?? null;
        } catch {
          return null;
        }
      })()
    : null;
  const groups: VaultGroup[] = [];
  const entries: VaultEntry[] = [];
  let attachmentCount = 0;

  const walk = (
    g: kdbxweb.KdbxGroup,
    parentId: string | null,
    ancestorInBin: boolean,
    depth: number,
    parentPath: string,
  ): number => {
    const gid = g.uuid.id;
    const isRecycle = recycleBin !== null && gid === recycleBin.uuid.id;
    const inRecycleBin = ancestorInBin || isRecycle;
    const isRoot = gid === root.uuid.id;
    const name = g.name || (isRoot ? "Root" : "Folder");
    const pathLabel = isRoot ? "Root" : parentPath ? `${parentPath} / ${name}` : name;
    let directCount = 0;
    const groupIdx = groups.length;
    groups.push({
      id: gid,
      name,
      parentId,
      depth,
      pathLabel,
      previousParentGroupId: g.previousParentGroup ? g.previousParentGroup.id : null,
      isRecycleBin: isRecycle,
      inRecycleBin,
      count: 0,
      totalEntryCount: 0,
    });
    for (const e of g.entries) {
      directCount++;
      const cur = readEntryFields(e);
      if (!inRecycleBin) attachmentCount += cur.attachments.length;
      const rawHist = Array.isArray(e.history) ? e.history : [];
      const history: VaultEntryHistoryItem[] = [];
      for (let i = rawHist.length - 1; i >= 0; i--) {
        const h = rawHist[i];
        const hf = readEntryFields(h);
        const nextSnap = i + 1 < rawHist.length ? readEntryFields(rawHist[i + 1]) : cur;
        history.push({
          index: i,
          updatedAt: h.times.lastModTime ? h.times.lastModTime.toISOString() : "",
          changedFields: diffFieldNames(hf, nextSnap),
          matchesCurrent: diffFieldNames(hf, cur).length === 0 && sameAttachments(h, e),
          ...hf,
        });
      }
      entries.push({
        id: e.uuid.id,
        groupId: gid,
        previousParentGroupId: e.previousParentGroup ? e.previousParentGroup.id : null,
        inRecycleBin,
        ...cur,
        createdAt: e.times.creationTime ? e.times.creationTime.toISOString() : "",
        updatedAt: e.times.lastModTime ? e.times.lastModTime.toISOString() : "",
        history,
      });
    }
    let totalCount = directCount;
    for (const sub of g.groups) {
      totalCount += walk(sub, gid, inRecycleBin, isRoot ? 1 : depth + 1, isRoot || isRecycle ? "" : pathLabel);
    }
    groups[groupIdx].count = directCount;
    groups[groupIdx].totalEntryCount = totalCount;
    return totalCount;
  };

  walk(root, null, false, 0, "");
  return {
    groups,
    entries,
    recycleBinId: recycleBin ? recycleBin.uuid.id : null,
    recycleBinEnabled,
    rootGroupId: root.uuid.id,
    attachmentCount,
    historyMaxItems: typeof db.meta.historyMaxItems === "number" ? db.meta.historyMaxItems : -1,
    historyMaxSize: typeof db.meta.historyMaxSize === "number" ? db.meta.historyMaxSize : -1,
  };
}

export function getAttachmentBytes(db: kdbxweb.Kdbx, entryId: string, name: string): Uint8Array | null {
  const entry = findEntryById(db, entryId);
  if (!entry) return null;
  return binaryBytes(entry.binaries.get(name));
}

export function getHistoryAttachmentBytes(
  db: kdbxweb.Kdbx,
  entryId: string,
  historyIndex: number,
  name: string,
): Uint8Array | null {
  const entry = findEntryById(db, entryId);
  if (!entry || !entry.history[historyIndex]) return null;
  return binaryBytes(entry.history[historyIndex].binaries.get(name));
}

export function findGroupById(db: kdbxweb.Kdbx, gid: string): kdbxweb.KdbxGroup | null {
  try {
    return db.getGroup(new kdbxweb.KdbxUuid(gid)) ?? null;
  } catch {
    return null;
  }
}

export function findEntryById(db: kdbxweb.Kdbx, id: string): kdbxweb.KdbxEntry | null {
  const walk = (g: kdbxweb.KdbxGroup): kdbxweb.KdbxEntry | null => {
    for (const e of g.entries) {
      if (e.uuid.id === id) return e;
    }
    for (const sub of g.groups) {
      const hit = walk(sub);
      if (hit) return hit;
    }
    return null;
  };
  return walk(db.getDefaultGroup());
}

export type EntryDraft = {
  id?: string;
  groupId: string;
  title: string;
  username: string;
  password: string;
  url: string;
  totp: string;
  totpField?: string;
  notes: string;
  tags: string[];
  favorite: boolean;
  expiresAt: string | null;
  customFields: VaultCustomField[];
  attachments: VaultAttachment[];
};

export function saveEntryToDb(db: kdbxweb.Kdbx, draft: EntryDraft, allowInBin = false): string {
  const targetGroup = findGroupById(db, draft.groupId) ?? db.getDefaultGroup();
  let entry = draft.id ? findEntryById(db, draft.id) : null;
  if (draft.id && !entry) {
    throw new Error("This entry was deleted on another device. Nothing was saved.");
  }
  if (entry && !allowInBin && entry.parentGroup && isGroupInsideBin(db, entry.parentGroup)) {
    throw new Error("This entry was moved to the Recycle Bin on another device. Nothing was saved.");
  }
  // Never save into a folder that is in the Recycle Bin by now: emptying the bin would take the entry with it.
  if (isGroupInsideBin(db, targetGroup) && !(entry?.parentGroup && isGroupInsideBin(db, entry.parentGroup))) {
    throw new Error("That folder was deleted. Choose another folder, then save again.");
  }
  if (!entry) {
    entry = db.createEntry(targetGroup);
  } else {
    entry.pushHistory();
    enforceHistoryLimits(db, entry);
    if (entry.parentGroup && entry.parentGroup.uuid.id !== targetGroup.uuid.id) {
      db.move(entry, targetGroup);
    }
  }
  entry.fields.set("Title", draft.title.trim() || "(Untitled)");
  entry.fields.set("UserName", draft.username);
  entry.fields.set("Password", kdbxweb.ProtectedValue.fromString(draft.password));
  entry.fields.set("URL", draft.url.trim());
  entry.fields.set("Notes", draft.notes);
  const tField = draft.totpField || "otp";
  if (draft.totp.trim()) {
    entry.fields.set(tField, kdbxweb.ProtectedValue.fromString(draft.totp.trim()));
  } else {
    entry.fields.delete("otp");
    entry.fields.delete("TOTP");
    entry.fields.delete("TimeOtp-Secret-Base32");
  }
  for (const k of Array.from(entry.fields.keys())) {
    if (!STANDARD_FIELDS.has(k)) entry.fields.delete(k);
  }
  for (const cf of draft.customFields) {
    const name = cf.name.trim();
    if (!name || STANDARD_FIELDS.has(name)) continue;
    entry.fields.set(name, cf.protected ? kdbxweb.ProtectedValue.fromString(cf.value) : cf.value);
  }
  const cleanTags = draft.tags.map((t) => t.trim()).filter(Boolean).filter((t) => t.toLowerCase() !== "favorite");
  if (draft.favorite) cleanTags.push("favorite");
  entry.tags = Array.from(new Set(cleanTags));
  if (draft.expiresAt) {
    entry.times.expires = true;
    entry.times.expiryTime = new Date(draft.expiresAt);
  } else {
    entry.times.expires = false;
  }
  entry.times.lastModTime = new Date();
  return entry.uuid.id;
}

export async function restoreEntryHistoryInDb(
  db: kdbxweb.Kdbx,
  entryId: string,
  historyIndex: number,
  expectedUpdatedAt?: string,
): Promise<"restored" | "unchanged"> {
  const entry = findEntryById(db, entryId);
  if (!entry) throw new Error("This entry was deleted on another device.");
  // Files keep times to the second, and two versions can share one: the position decides first.
  const second = (t?: string) => (t ?? "").slice(0, 19);
  const isIt = (h?: kdbxweb.KdbxEntry) => second(h?.times.lastModTime?.toISOString()) === second(expectedUpdatedAt);
  const at = entry.history[historyIndex];
  const target = !expectedUpdatedAt || (at && isIt(at)) ? at : entry.history.find(isIt);
  if (!target) throw new Error("That older version is no longer in the history.");
  const curSnap = readEntryFields(entry);
  const oldSnap = readEntryFields(target);
  if (diffFieldNames(oldSnap, curSnap).length === 0 && sameAttachments(target, entry)) {
    return "unchanged";
  }
  // Preserve current version in history first (respecting db.meta history limits).
  entry.pushHistory();
  enforceHistoryLimits(db, entry);

  // Restore all fields, tags, expiry, custom fields, and attachments.
  entry.fields.clear();
  for (const [k, v] of target.fields.entries()) {
    if (v instanceof kdbxweb.ProtectedValue) {
      entry.fields.set(k, kdbxweb.ProtectedValue.fromString(v.getText()));
    } else {
      entry.fields.set(k, String(v ?? ""));
    }
  }
  entry.tags = Array.isArray(target.tags) ? [...target.tags] : [];
  entry.times.expires = Boolean(target.times.expires);
  if (target.times.expiryTime) {
    entry.times.expiryTime = new Date(target.times.expiryTime.getTime());
  }
  entry.binaries.clear();
  for (const [name, bin] of target.binaries.entries()) {
    const bytes = binaryBytes(bin);
    if (bytes) {
      const ref = await db.createBinary(bytes.slice().buffer);
      entry.binaries.set(name, ref);
    }
  }
  entry.times.lastModTime = new Date();
  return "restored";
}

export function clearEntryHistoryInDb(db: kdbxweb.Kdbx, entryId: string): void {
  const entry = findEntryById(db, entryId);
  if (!entry) throw new Error("This entry was deleted on another device.");
  if (entry.history.length > 0) {
    entry.removeHistory(0, entry.history.length);
  }
}

export function isGroupInAncestorChain(group: kdbxweb.KdbxGroup, possibleAncestor: kdbxweb.KdbxGroup): boolean {
  let cur: kdbxweb.KdbxGroup | undefined = group;
  while (cur) {
    if (cur.uuid.id === possibleAncestor.uuid.id) return true;
    cur = cur.parentGroup;
  }
  return false;
}

function isGroupInsideBin(db: kdbxweb.Kdbx, group: kdbxweb.KdbxGroup): boolean {
  const bin = recycleBinGroup(db);
  return bin !== null && isGroupInAncestorChain(group, bin);
}

export function deleteEntryFromDb(db: kdbxweb.Kdbx, id: string, permanent: boolean): "binned" | "deleted" {
  const entry = findEntryById(db, id);
  if (!entry) throw new Error("This entry was already deleted on another device.");
  // What was asked for is fixed when the button is pressed, never decided again on a newer file.
  const inBin = Boolean(entry.parentGroup && isGroupInsideBin(db, entry.parentGroup));
  if (permanent) {
    if (!inBin && recycleBinGroup(db)) throw new Error("This entry is no longer in the Recycle Bin. Nothing was deleted.");
    db.move(entry, undefined);
    return "deleted";
  }
  if (inBin) return "binned";
  const bin = recycleBinForDelete(db);
  if (!bin) throw new Error("The Recycle Bin was switched off on another device. Nothing was deleted.");
  db.move(entry, bin);
  entry.times.lastModTime = new Date();
  return "binned";
}

export function restoreEntryFromBinInDb(db: kdbxweb.Kdbx, id: string): string {
  const entry = findEntryById(db, id);
  if (!entry) throw new Error("This entry is no longer in the Recycle Bin (it may have been emptied on another device).");
  const root = db.getDefaultGroup();
  const bin = recycleBinGroup(db);
  if (!bin || !entry.parentGroup || !isGroupInsideBin(db, entry.parentGroup)) {
    throw new Error("This entry is already outside the Recycle Bin.");
  }
  let target: kdbxweb.KdbxGroup | null = entry.previousParentGroup
    ? findGroupById(db, entry.previousParentGroup.id)
    : null;
  if (!target || isGroupInsideBin(db, target)) {
    target = root.groups.find((g) => g.uuid.id !== bin.uuid.id) ?? root;
  }
  db.move(entry, target);
  entry.times.lastModTime = new Date();
  return target.uuid.id === root.uuid.id ? "Root" : target.name || "Folder";
}

/** Removes only what the person saw (`seen`: entry and folder ids) and what is still in the bin. */
export function emptyRecycleBinInDb(db: kdbxweb.Kdbx, seen: ReadonlySet<string>): number {
  const bin = recycleBinGroup(db);
  if (!bin) return 0;
  let removed = 0;
  const empty = (g: kdbxweb.KdbxGroup) => {
    for (const e of [...g.entries]) {
      if (!seen.has(e.uuid.id)) continue;
      db.move(e, undefined);
      removed++;
    }
    for (const sub of [...g.groups]) {
      empty(sub);
      // A folder that still holds something not seen stays, with it.
      if (seen.has(sub.uuid.id) && !sub.entries.length && !sub.groups.length) db.move(sub, undefined);
    }
  };
  empty(bin);
  return removed;
}

export function createGroupInDb(db: kdbxweb.Kdbx, name: string, parentId?: string | null): string {
  const clean = name.trim();
  if (!clean) throw new Error("Enter a folder name.");
  const parent = (parentId ? findGroupById(db, parentId) : null) ?? db.getDefaultGroup();
  if (isGroupInsideBin(db, parent)) {
    throw new Error("Cannot create a folder inside the Recycle Bin.");
  }
  const g = db.createGroup(parent, clean);
  return g.uuid.id;
}

export function renameGroupInDb(db: kdbxweb.Kdbx, groupId: string, name: string): void {
  const clean = name.trim();
  if (!clean) throw new Error("Enter a folder name.");
  const root = db.getDefaultGroup();
  const bin = recycleBinGroup(db);
  const g = findGroupById(db, groupId);
  if (!g) throw new Error("That folder no longer exists.");
  if (g.uuid.id === root.uuid.id || (bin && g.uuid.id === bin.uuid.id)) {
    throw new Error("The top folder and Recycle Bin cannot be renamed.");
  }
  g.name = clean;
  g.times.lastModTime = new Date();
}

export function moveGroupInDb(db: kdbxweb.Kdbx, groupId: string, newParentId: string): void {
  const root = db.getDefaultGroup();
  const bin = recycleBinGroup(db);
  const g = findGroupById(db, groupId);
  const target = findGroupById(db, newParentId);
  if (!g) throw new Error("That folder no longer exists.");
  if (!target) throw new Error("The destination folder no longer exists.");
  if (g.uuid.id === root.uuid.id || (bin && g.uuid.id === bin.uuid.id)) {
    throw new Error("The top folder and Recycle Bin cannot be moved.");
  }
  if (isGroupInAncestorChain(target, g)) {
    throw new Error("A folder cannot be moved into itself or one of its own subfolders.");
  }
  if (bin && isGroupInAncestorChain(target, bin)) {
    throw new Error("Use Delete to move a folder to the Recycle Bin.");
  }
  db.move(g, target);
  g.times.lastModTime = new Date();
}

export function deleteGroupInDb(
  db: kdbxweb.Kdbx,
  groupId: string,
  permanent: boolean,
  seen: ReadonlySet<string>,
): { binned: boolean; entries: number } {
  const root = db.getDefaultGroup();
  const bin = recycleBinGroup(db);
  const g = findGroupById(db, groupId);
  if (!g) throw new Error("That folder no longer exists.");
  if (g.uuid.id === root.uuid.id || (bin && g.uuid.id === bin.uuid.id)) {
    throw new Error("The top folder and Recycle Bin cannot be deleted.");
  }
  const countEntries = (node: kdbxweb.KdbxGroup): number =>
    node.entries.length + node.groups.reduce((s, sub) => s + countEntries(sub), 0);
  const entries = countEntries(g);
  const inBin = isGroupInsideBin(db, g);
  if (permanent) {
    const unseen = (node: kdbxweb.KdbxGroup): boolean =>
      node.entries.some((e) => !seen.has(e.uuid.id)) || node.groups.some((s) => !seen.has(s.uuid.id) || unseen(s));
    if (!inBin && recycleBinGroup(db)) throw new Error("This folder is no longer in the Recycle Bin. Nothing was deleted.");
    if (unseen(g)) throw new Error("This folder was changed on another device. Nothing was deleted.");
    db.move(g, undefined);
    return { binned: false, entries };
  }
  if (inBin) return { binned: true, entries };
  const into = recycleBinForDelete(db);
  if (!into) throw new Error("The Recycle Bin was switched off on another device. Nothing was deleted.");
  db.move(g, into);
  g.times.lastModTime = new Date();
  return { binned: true, entries };
}

export function restoreGroupFromBinInDb(db: kdbxweb.Kdbx, groupId: string): string {
  const root = db.getDefaultGroup();
  const bin = recycleBinGroup(db);
  const g = findGroupById(db, groupId);
  if (!g) throw new Error("That folder is no longer in the Recycle Bin (it may have been emptied on another device).");
  if (!bin || !isGroupInsideBin(db, g) || g.uuid.id === bin.uuid.id) {
    throw new Error("That folder is already outside the Recycle Bin.");
  }
  let target: kdbxweb.KdbxGroup | null = g.previousParentGroup
    ? findGroupById(db, g.previousParentGroup.id)
    : null;
  if (!target || isGroupInsideBin(db, target)) {
    target = root;
  }
  db.move(g, target);
  g.times.lastModTime = new Date();
  return target.uuid.id === root.uuid.id ? "Root" : target.name || "Folder";
}

export async function addAttachmentToEntry(
  db: kdbxweb.Kdbx,
  entryId: string,
  name: string,
  bytes: Uint8Array,
): Promise<void> {
  const entry = findEntryById(db, entryId);
  if (!entry) throw new Error("This entry was deleted on another device.");
  entry.pushHistory();
  enforceHistoryLimits(db, entry);
  const binRef = await db.createBinary(bytes.slice().buffer);
  entry.binaries.set(name, binRef);
  entry.times.lastModTime = new Date();
}

export function removeAttachmentFromEntry(db: kdbxweb.Kdbx, entryId: string, name: string): void {
  const entry = findEntryById(db, entryId);
  if (!entry) throw new Error("This entry was deleted on another device.");
  entry.pushHistory();
  enforceHistoryLimits(db, entry);
  entry.binaries.delete(name);
  entry.times.lastModTime = new Date();
}

// ------------------------------------------------------------------ safe URL helper
export function safeHttpUrl(raw: string): string | null {
  const s = (raw || "").trim();
  if (!s) return null;
  try {
    const u = new URL(s);
    if (u.protocol === "https:" || u.protocol === "http:") return u.href;
  } catch {
    return null;
  }
  return null;
}

// ------------------------------------------------------------------ random password generator
export type GenOptions = {
  length: number;
  upper: boolean;
  lower: boolean;
  digits: boolean;
  symbols: boolean;
  avoidAmbiguous: boolean;
};

function randomInt(max: number): number {
  const arr = new Uint32Array(1);
  const limit = Math.floor(0x100000000 / max) * max;
  let v = 0;
  do {
    crypto.getRandomValues(arr);
    v = arr[0];
  } while (v >= limit);
  return v % max;
}

export function generatePassword(opts: GenOptions): { password: string; entropy: number } {
  let upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  let lower = "abcdefghijklmnopqrstuvwxyz";
  let digits = "0123456789";
  const symbols = "!@#$%^&*()-_=+[]{}:;,.?/";
  if (opts.avoidAmbiguous) {
    upper = upper.replace(/[IO]/g, "");
    lower = lower.replace(/[lo]/g, "");
    digits = digits.replace(/[01]/g, "");
  }
  const pools: string[] = [];
  if (opts.upper) pools.push(upper);
  if (opts.lower) pools.push(lower);
  if (opts.digits) pools.push(digits);
  if (opts.symbols) pools.push(symbols);
  if (pools.length === 0) pools.push(lower, upper, digits);
  const all = pools.join("");
  const len = Math.max(8, Math.min(128, Math.round(opts.length)));
  const chars: string[] = [];
  for (let i = 0; i < pools.length && i < len; i++) {
    const p = pools[i];
    chars.push(p[randomInt(p.length)]);
  }
  while (chars.length < len) {
    chars.push(all[randomInt(all.length)]);
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  const entropy = Math.round(len * Math.log2(Math.max(2, all.length)));
  return { password: chars.join(""), entropy };
}

export function passwordStrength(pw: string): { label: string; score: number; tone: "ok" | "warn" | "bad" } {
  if (!pw) return { label: "Empty", score: 0, tone: "bad" };
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 32;
  const bits = pw.length * Math.log2(Math.max(2, pool));
  if (bits >= 75) return { label: "Strong", score: 100, tone: "ok" };
  if (bits >= 52) return { label: "Good", score: 72, tone: "ok" };
  if (bits >= 35) return { label: "Fair", score: 45, tone: "warn" };
  return { label: "Weak", score: 22, tone: "bad" };
}

// ------------------------------------------------------------------ client-side TOTP (RFC 6238)
function decodeBase32(secret: string): Uint8Array<ArrayBuffer> {
  const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = secret.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = alpha.indexOf(clean[i]);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  const buf = new ArrayBuffer(out.length);
  const bytes = new Uint8Array(buf);
  bytes.set(out);
  return bytes;
}

export async function totpCode(raw: string): Promise<{ code: string; remaining: number; period: number } | null> {
  const trimmed = (raw || "").trim();
  if (!trimmed) return null;
  let secret = trimmed;
  let digits = 6;
  let period = 30;
  let alg: "SHA-1" | "SHA-256" | "SHA-512" = "SHA-1";
  if (trimmed.toLowerCase().startsWith("otpauth://")) {
    try {
      const u = new URL(trimmed);
      secret = u.searchParams.get("secret") || "";
      digits = Number(u.searchParams.get("digits") || "6") || 6;
      period = Number(u.searchParams.get("period") || "30") || 30;
      const a = (u.searchParams.get("algorithm") || "SHA1").toUpperCase();
      if (a === "SHA256" || a === "SHA-256") alg = "SHA-256";
      else if (a === "SHA512" || a === "SHA-512") alg = "SHA-512";
    } catch {
      return null;
    }
  }
  if (!secret) return null;
  const keyBytes = decodeBase32(secret);
  if (keyBytes.length === 0) return null;
  const epoch = Math.floor(Date.now() / 1000);
  const counter = Math.floor(epoch / period);
  const remaining = period - (epoch % period);
  const msg = new ArrayBuffer(8);
  const dv = new DataView(msg);
  dv.setUint32(4, counter >>> 0, false);
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: alg }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const offset = sig[sig.length - 1] & 0x0f;
  const bin =
    ((sig[offset] & 0x7f) << 24) |
    ((sig[offset + 1] & 0xff) << 16) |
    ((sig[offset + 2] & 0xff) << 8) |
    (sig[offset + 3] & 0xff);
  const mod = 10 ** digits;
  return { code: String(bin % mod).padStart(digits, "0"), remaining, period };
}

export async function deriveExportKey(
  passphrase: string,
  salt: Uint8Array<ArrayBuffer>,
  iter = EXPORT_PBKDF2_ITERS,
): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: iter, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

// ------------------------------------------------------------------ clipboard helper (survives view changes)
let _clipClearTimer: ReturnType<typeof setTimeout> | null = null;

async function writeClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // The WebView may refuse the Clipboard API; try the selection copy below.
  }
  try {
    const area = document.createElement("textarea");
    area.value = text;
    area.readOnly = true;
    area.tabIndex = -1;
    area.setAttribute("aria-hidden", "true");
    area.className = "sr-only";
    document.body.append(area);
    area.focus({ preventScroll: true });
    area.select();
    const ok = document.execCommand("copy");
    area.remove();
    return ok;
  } catch {
    return false;
  }
}

export async function copyWithAutoClear(text: string, seconds = 30): Promise<boolean> {
  if (!text) return false;
  if (!(await writeClipboard(text))) return false;
  if (_clipClearTimer) clearTimeout(_clipClearTimer);
  if (seconds > 0) {
    _clipClearTimer = setTimeout(() => {
      _clipClearTimer = null;
      // Only clear via Clipboard API when focused; never steal focus with a fallback textarea.
      if (document.hasFocus() && navigator.clipboard?.writeText) {
        void navigator.clipboard.writeText("").catch(() => {});
      }
    }, seconds * 1000);
  }
  return true;
}
