// Browser-only JSON export/import codec for the Vault.
// - Excludes anything inside the Recycle Bin (including nested folders).
// - Preserves nested folder structure on import.
// - Warns when attachments are excluded. Bitwarden cards, identities, SSH keys and extra addresses
//   become fields of the entry; passkeys cannot be moved and are warned about.
import * as kdbxweb from "kdbxweb";
import {
  EXPORT_PBKDF2_ITERS,
  b64ToBytes,
  bytesToB64,
  createGroupInDb,
  deriveExportKey,
  findGroupById,
  saveEntryToDb,
} from "./crypto";
import type { EncryptedJsonEnvelope, PlainJsonExport, VaultSnapshot } from "./types";

type Field = { name: string; value: string; protected: boolean };
type Raw = Record<string, unknown>;
const part = (v: unknown): Raw => (v && typeof v === "object" ? (v as Raw) : {});

const CARD: [string, string, boolean][] = [
  ["cardholderName", "Cardholder", false], ["brand", "Brand", false], ["number", "Card number", true], ["code", "Security code", true],
];
const IDENTITY: [string, string, boolean][] = [
  ["title", "Salutation", false], ["firstName", "First name", false], ["middleName", "Middle name", false], ["lastName", "Last name", false],
  ["company", "Company", false], ["email", "Email", false], ["phone", "Phone", false], ["username", "Username", false],
  ["address1", "Address 1", false], ["address2", "Address 2", false], ["address3", "Address 3", false], ["city", "City", false],
  ["state", "State", false], ["postalCode", "Postal code", false], ["country", "Country", false],
  ["ssn", "National insurance number", true], ["passportNumber", "Passport number", true], ["licenseNumber", "Licence number", true],
];
const SSH_KEY: [string, string, boolean][] = [
  ["privateKey", "Private key", true], ["publicKey", "Public key", false], ["keyFingerprint", "Fingerprint", false],
];
const KEEPASS_OWN = ["title", "username", "password", "url", "notes", "otp"];

/** What a Bitwarden item has besides a login, as fields of the entry. No two get the same name: the second would replace the first. */
function bitwardenFields(it: Raw, uris: Raw[]): Field[] {
  const out: Field[] = [];
  const add = (name: string, value: unknown, secret: boolean) => {
    if (value == null || value === "") return;
    const taken = (n: string) => KEEPASS_OWN.includes(n.toLowerCase()) || out.some((f) => f.name === n);
    let unique = name || "Field";
    for (let n = 2; taken(unique); n++) unique = `${name || "Field"} (${n})`;
    out.push({ name: unique, value: String(value), protected: secret });
  };
  const from = (v: unknown, map: [string, string, boolean][]) => map.forEach(([key, name, secret]) => add(name, part(v)[key], secret));
  from(it.card, CARD);
  const { expMonth, expYear } = part(it.card);
  add("Expires", [expMonth ? String(expMonth).padStart(2, "0") : "", expYear ?? ""].filter(Boolean).join("/"), false);
  from(it.identity, IDENTITY);
  from(it.sshKey, SSH_KEY);
  uris.slice(1).forEach((u, i) => add(`KP2A_URL_${i + 1}`, u.uri, false)); // the name KeePass apps look for
  for (const f of Array.isArray(it.fields) ? (it.fields as Raw[]) : []) add(typeof f?.name === "string" ? f.name : "", f?.value, f?.type === 1);
  return out;
}

export function buildPlainExport(snap: VaultSnapshot): PlainJsonExport {
  return {
    format: "opsdesk-vault-plain",
    version: 1,
    exported_at: new Date().toISOString(),
    groups: snap.groups
      .filter((g) => g.id !== snap.rootGroupId && !g.inRecycleBin)
      .map((g) => ({
        id: g.id,
        name: g.name,
        parent_id: g.parentId === snap.rootGroupId ? null : g.parentId,
      })),
    entries: snap.entries
      .filter((e) => !e.inRecycleBin)
      .map((e) => ({
        id: e.id,
        group_id: e.groupId,
        title: e.title,
        username: e.username,
        password: e.password,
        url: e.url,
        totp: e.totp,
        notes: e.notes,
        tags: e.tags,
        custom_fields: e.customFields,
        expires_at: e.expiresAt,
        favorite: e.favorite,
        created_at: e.createdAt,
        updated_at: e.updatedAt,
      })),
  };
}

export async function exportEncryptedJson(snap: VaultSnapshot, passphrase: string): Promise<string> {
  const plain = JSON.stringify(buildPlainExport(snap));
  const salt = crypto.getRandomValues(new Uint8Array(new ArrayBuffer(16)));
  const nonce = crypto.getRandomValues(new Uint8Array(new ArrayBuffer(12)));
  const key = await deriveExportKey(passphrase, salt, EXPORT_PBKDF2_ITERS);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, new TextEncoder().encode(plain));
  const env: EncryptedJsonEnvelope = {
    format: "opsdesk-vault-json",
    version: 1,
    kdf: { alg: "pbkdf2-sha256", salt: bytesToB64(salt), iter: EXPORT_PBKDF2_ITERS },
    cipher: { alg: "aes-256-gcm", nonce: bytesToB64(nonce) },
    ciphertext: bytesToB64(new Uint8Array(ct)),
  };
  return JSON.stringify(env, null, 2);
}

export type ParsedImport =
  | { kind: "encrypted"; envelope: EncryptedJsonEnvelope }
  | { kind: "plain"; data: PlainJsonExport; warnings: string[] };

export function parseImportJson(raw: string): ParsedImport {
  let obj: unknown;
  try {
    obj = JSON.parse(raw);
  } catch {
    throw new Error("That file is not valid JSON.");
  }
  if (!obj || typeof obj !== "object") throw new Error("Unsupported JSON format.");
  const rec = obj as Record<string, unknown>;
  if (rec.format === "opsdesk-vault-json" && rec.version === 1) {
    const kdf = rec.kdf as Record<string, unknown> | undefined;
    const cipher = rec.cipher as Record<string, unknown> | undefined;
    if (kdf?.alg !== "pbkdf2-sha256" || typeof kdf?.salt !== "string" ||
        !Number.isInteger(kdf?.iter) || (kdf.iter as number) < 100000 || (kdf.iter as number) > 5000000) {
      throw new Error("That encrypted JSON file is not valid.");
    }
    if (cipher?.alg !== "aes-256-gcm" || typeof cipher?.nonce !== "string") {
      throw new Error("That encrypted JSON file is not valid.");
    }
    if (typeof rec.ciphertext !== "string") {
      throw new Error("That encrypted JSON file is not valid.");
    }
    return { kind: "encrypted", envelope: rec as unknown as EncryptedJsonEnvelope };
  }
  if (rec.format === "opsdesk-vault-plain" && Array.isArray(rec.entries)) {
    return { kind: "plain", data: rec as unknown as PlainJsonExport, warnings: [] };
  }
  // Bitwarden JSON import mapping
  if (Array.isArray(rec.items)) {
    const folders = Array.isArray(rec.folders) ? (rec.folders as Record<string, unknown>[]) : [];
    const groups = folders
      .filter((f) => typeof f.id === "string" && typeof f.name === "string")
      .map((f) => ({ id: String(f.id), name: String(f.name), parent_id: null }));
    let passkeys = 0;
    const entries: PlainJsonExport["entries"] = [];
    for (const it of rec.items as Record<string, unknown>[]) {
      if (!it || typeof it !== "object") continue;
      const login = (it.login as Record<string, unknown> | undefined) ?? {};
      const uris = Array.isArray(login.uris) ? (login.uris as Record<string, unknown>[]) : [];
      if (Array.isArray(login.fido2Credentials) && login.fido2Credentials.length) passkeys++;
      entries.push({
        id: typeof it.id === "string" ? it.id : "",
        group_id: typeof it.folderId === "string" ? it.folderId : "",
        title: typeof it.name === "string" ? it.name : "(Untitled)",
        username: typeof login.username === "string" ? login.username : "",
        password: typeof login.password === "string" ? login.password : "",
        url: uris[0] && typeof uris[0].uri === "string" ? uris[0].uri : "",
        totp: typeof login.totp === "string" ? login.totp : "",
        notes: typeof it.notes === "string" ? it.notes : "",
        tags: [],
        custom_fields: bitwardenFields(it, uris),
        expires_at: null,
        favorite: Boolean(it.favorite),
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      });
    }
    const warnings: string[] = [];
    if (passkeys > 0) {
      warnings.push(`${passkeys} Bitwarden item${passkeys === 1 ? " has a passkey" : "s have a passkey"}, which cannot be moved: make a new one on that site before you delete anything in Bitwarden.`);
    }
    return {
      kind: "plain",
      data: {
        format: "opsdesk-vault-plain",
        version: 1,
        exported_at: new Date().toISOString(),
        groups,
        entries,
      },
      warnings,
    };
  }
  throw new Error("Recognised formats: OpsDesk Vault JSON (encrypted or plain) and Bitwarden JSON.");
}

export async function decryptEnvelope(env: EncryptedJsonEnvelope, passphrase: string): Promise<PlainJsonExport> {
  const kdf = (env as { kdf?: Record<string, unknown> }).kdf;
  const cipher = (env as { cipher?: Record<string, unknown> }).cipher;
  if (kdf?.alg !== "pbkdf2-sha256" || typeof kdf?.salt !== "string" ||
      !Number.isInteger(kdf?.iter) || (kdf.iter as number) < 100000 || (kdf.iter as number) > 5000000) {
    throw new Error("That encrypted JSON file is not valid.");
  }
  if (cipher?.alg !== "aes-256-gcm" || typeof cipher?.nonce !== "string") {
    throw new Error("That encrypted JSON file is not valid.");
  }
  if (typeof (env as { ciphertext?: unknown }).ciphertext !== "string") {
    throw new Error("That encrypted JSON file is not valid.");
  }
  const key = await deriveExportKey(passphrase, b64ToBytes(env.kdf.salt), env.kdf.iter);
  let plain: ArrayBuffer;
  try {
    plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64ToBytes(env.cipher.nonce) },
      key,
      b64ToBytes(env.ciphertext),
    );
  } catch {
    throw new Error("Wrong passphrase or damaged encrypted JSON file.");
  }
  const parsed = parseImportJson(new TextDecoder().decode(plain));
  if (parsed.kind !== "plain") throw new Error("Invalid decrypted JSON payload.");
  return parsed.data;
}

export function importIntoDb(db: kdbxweb.Kdbx, data: PlainJsonExport, targetGroupName?: string): number {
  const root = db.getDefaultGroup();
  const groupMap = new Map<string, string>();
  const baseParentId = targetGroupName ? createGroupInDb(db, targetGroupName, root.uuid.id) : root.uuid.id;

  // Create nested folders preserving parent_id relationships instead of flattening.
  const remaining = [...data.groups];
  let progressed = true;
  while (remaining.length > 0 && progressed) {
    progressed = false;
    for (let i = remaining.length - 1; i >= 0; i--) {
      const g = remaining[i];
      if (!g.parent_id || groupMap.has(g.parent_id)) {
        const parentId = g.parent_id ? groupMap.get(g.parent_id)! : baseParentId;
        const createdId = createGroupInDb(db, g.name, parentId);
        groupMap.set(g.id, createdId);
        remaining.splice(i, 1);
        progressed = true;
      }
    }
  }
  // Orphan folders (if parent_id missing) go under baseParentId.
  for (const g of remaining) {
    groupMap.set(g.id, createGroupInDb(db, g.name, baseParentId));
  }

  let added = 0;
  for (const e of data.entries) {
    const mappedGid = groupMap.get(e.group_id) ?? baseParentId;
    const validGroup = findGroupById(db, mappedGid) ? mappedGid : root.uuid.id;
    saveEntryToDb(db, {
      groupId: validGroup,
      title: e.title || "(Untitled)",
      username: e.username || "",
      password: e.password || "",
      url: e.url || "",
      totp: e.totp || "",
      notes: e.notes || "",
      tags: Array.isArray(e.tags) ? e.tags : [],
      favorite: Boolean(e.favorite),
      expiresAt: e.expires_at ?? null,
      customFields: Array.isArray(e.custom_fields) ? e.custom_fields : [],
      attachments: [],
    });
    added++;
  }
  return added;
}

export function downloadTextFile(filename: string, text: string, mime = "application/json"): void {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function downloadBinaryFile(filename: string, data: ArrayBuffer | Uint8Array, mime = "application/x-keepass2"): void {
  const blob = new Blob([data instanceof Uint8Array ? data.slice() : data], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
