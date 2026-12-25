// One dialog that takes single values out of the vault, for a place outside it (a stack's settings).
// The vault stays zero knowledge: it is fetched and opened here, only titles are listed, only the chosen
// field is read, and the opened vault is dropped on the answer, on close, at its lock time, when the page
// is left and when the session ends.
import type * as kdbxweb from "kdbxweb";
import { useEffect, useRef, useState } from "preact/hooks";
import { SIGNED_OUT } from "../../api";
import { ask } from "../../modal";
import { fetchVaultBlob, listVaults } from "./api";
import { openVaultDb, recycleBinGroup } from "./crypto";
import type { VaultSlot } from "./types";
import "./pick.css";
import "./phone-vault.css";

/** Where a value came from: ids only, never a title or the value. `field` is "username", "password",
 * "url" or "custom:<name>". */
export type VaultRef = { vault: string; entry: string; field: string };
export type Picked = { value: string; ref: VaultRef };

const STANDARD: [field: string, key: string, label: string][] = [
  ["username", "UserName", "Username"],
  ["password", "Password", "Password"],
  ["url", "URL", "Website"],
];
const NOT_CUSTOM = new Set(["Title", "UserName", "Password", "URL", "Notes"]);

type Row = { id: string; title: string; username: string };

const text = (v: unknown): string =>
  !v ? "" : typeof v === "string" ? v : (v as kdbxweb.ProtectedValue).getText();

function entriesOf(db: kdbxweb.Kdbx): kdbxweb.KdbxEntry[] {
  const bin = recycleBinGroup(db);
  const out: kdbxweb.KdbxEntry[] = [];
  const walk = (group: kdbxweb.KdbxGroup) => {
    if (bin && group.uuid.id === bin.uuid.id) return;
    out.push(...group.entries);
    group.groups.forEach(walk);
  };
  walk(db.getDefaultGroup());
  return out;
}

/** The fields of one entry that may be taken: not notes, and no one-time code secrets. */
function fieldsOf(entry: kdbxweb.KdbxEntry): { field: string; label: string }[] {
  const out = STANDARD.filter(([, key]) => text(entry.fields.get(key))).map(([field, , label]) => ({ field, label }));
  for (const [key, v] of entry.fields.entries()) {
    if (NOT_CUSTOM.has(key) || /otp/i.test(key)) continue;
    const value = text(v);
    if (value && !value.startsWith("otpauth:")) out.push({ field: `custom:${key}`, label: key });
  }
  return out;
}

/** The value a reference points at, or why it cannot be used. */
function valueOf(entry: kdbxweb.KdbxEntry | undefined, field: string): { value: string } | { why: string } {
  if (!entry) return { why: "its entry is not in the vault any more" };
  if (!fieldsOf(entry).some((f) => f.field === field)) return { why: "that field is empty or gone" };
  const key = field.startsWith("custom:") ? field.slice(7) : STANDARD.find(([f]) => f === field)![1];
  const value = text(entry.fields.get(key));
  if (/[\r\n\0]/.test(value)) return { why: "its value has a line break, and an env file holds one line per value" };
  return { value };
}

function VaultWindow({
  server,
  vaultId,
  links,
  done,
}: {
  server: string;
  /** Set when fresh values are wanted: the vault they are in. */
  vaultId: string;
  links: Record<string, VaultRef> | null;
  done: (result: Picked | Record<string, string> | null) => void;
}) {
  const [slots, setSlots] = useState<VaultSlot[] | null>(null);
  const [slotId, setSlotId] = useState(vaultId);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [rows, setRows] = useState<Row[] | null>(null);
  const [query, setQuery] = useState("");
  const [chosen, setChosen] = useState("");
  // Fresh values wait here until the person has seen which entries they come from.
  const [review, setReview] = useState<{ name: string; from: string }[] | null>(null);
  const pending = useRef<Record<string, string>>({});
  const db = useRef<kdbxweb.Kdbx | null>(null);
  const keyfile = useRef<Uint8Array | null>(null);
  const alive = useRef(true);
  const slot = slots?.find((s) => s.id === slotId) ?? null;

  function drop() {
    db.current = null;
    pending.current = {};
    keyfile.current?.fill(0);
    keyfile.current = null;
  }

  useEffect(() => {
    alive.current = true;
    listVaults().then(
      (list) => {
        if (!alive.current) return;
        const ready = list.filter((s) => s.initialized || s.error);
        setSlots(ready);
        setSlotId((id) => id || ready[0]?.id || "");
      },
      (e) => alive.current && (setSlots([]), setError(e instanceof Error ? e.message : String(e))),
    );
    const leave = () => done(null);
    addEventListener("pagehide", leave);
    addEventListener("popstate", leave);
    addEventListener(SIGNED_OUT, leave);
    return () => {
      alive.current = false;
      drop();
      removeEventListener("pagehide", leave);
      removeEventListener("popstate", leave);
      removeEventListener(SIGNED_OUT, leave);
    };
  }, []);

  // The vault's own lock time, by the clock so that sleep counts, restarted by use of the window.
  useEffect(() => {
    if (!rows && !review) return;
    const secs = slot?.auto_lock_secs || 300;
    let until = Date.now() + secs * 1000;
    const check = () => {
      if (Date.now() >= until) done(null);
    };
    const used = () => {
      check();
      until = Date.now() + secs * 1000;
    };
    const timer = setInterval(check, 1000);
    addEventListener("pointerdown", used, true);
    addEventListener("keydown", used, true);
    document.addEventListener("visibilitychange", check);
    return () => {
      clearInterval(timer);
      removeEventListener("pointerdown", used, true);
      removeEventListener("keydown", used, true);
      document.removeEventListener("visibilitychange", check);
    };
  }, [rows !== null, review !== null]);

  async function unlock(e: Event) {
    e.preventDefault();
    if (!slot) return;
    setBusy(true);
    setError("");
    try {
      // A passkey confirmation is asked for here when the server wants one.
      const { data } = await fetchVaultBlob(slot.id);
      if (!data) throw new Error("This vault has no file yet.");
      const opened = await openVaultDb(data, password, keyfile.current);
      if (!alive.current) return;
      setPassword("");
      keyfile.current?.fill(0);
      keyfile.current = null;
      if (links) {
        const byId = new Map(entriesOf(opened).map((en) => [en.uuid.id, en]));
        const values: Record<string, string> = {};
        const missing: string[] = [];
        const from: { name: string; from: string }[] = [];
        for (const [name, ref] of Object.entries(links)) {
          const found = byId.get(ref.entry);
          const got = valueOf(found, ref.field);
          if ("why" in got) {
            missing.push(`${name}: ${got.why}`);
            continue;
          }
          values[name] = got.value;
          const label = fieldsOf(found!).find((f) => f.field === ref.field)!.label;
          from.push({ name, from: `${text(found!.fields.get("Title")) || "(no title)"}, ${label}` });
        }
        if (missing.length) throw new Error(`Nothing was changed. ${missing.join("; ")}.`);
        pending.current = values;
        setReview(from);
        return;
      }
      db.current = opened;
      setRows(
        entriesOf(opened)
          .map((en) => ({ id: en.uuid.id, title: text(en.fields.get("Title")), username: text(en.fields.get("UserName")) }))
          .sort((a, b) => a.title.localeCompare(b.title)),
      );
    } catch (e) {
      if (alive.current) setError(e instanceof Error ? e.message : ((e as { error?: { message?: string } }).error?.message ?? "Could not open this vault."));
    } finally {
      if (alive.current) setBusy(false);
    }
  }

  function take(field: string) {
    const entry = db.current && entriesOf(db.current).find((en) => en.uuid.id === chosen);
    const got = valueOf(entry ?? undefined, field);
    if ("value" in got) done({ value: got.value, ref: { vault: slotId, entry: chosen, field } });
    else setError(`That cannot be used: ${got.why}.`);
  }

  const q = query.trim().toLowerCase();
  const found = rows?.filter((r) => !q || r.title.toLowerCase().includes(q) || r.username.toLowerCase().includes(q));
  const entry = chosen && db.current ? entriesOf(db.current).find((en) => en.uuid.id === chosen) : undefined;

  return (
    <div class="net-form vp">
      {server ? (
        <p>
          {links ? "These values are" : "This value is"} stored on <strong>{server}</strong> so the stack can start by
          itself. The rest of the vault stays locked.
        </p>
      ) : (
        <p>Only the value you pick leaves the vault. It goes into the field, as if you had typed it.</p>
      )}
      {links && <p>New values restart the stack if it is running: {Object.keys(links).join(", ")}.</p>}
      {error && <p class="error" role="alert">{error}</p>}
      {review ? (
        <>
          <ul class="vp-list">
            {review.map((r) => (
              <li key={r.name} class="vp-row">
                <span>{r.name}</span>
                <small>{r.from}</small>
              </li>
            ))}
          </ul>
          <div class="btn-row">
            <button type="button" class="btn" onClick={() => done(pending.current)}>Send these values</button>
          </div>
        </>
      ) : slots === null ? (
        <p role="status">Loading…</p>
      ) : !slot ? (
        !error && <p>{vaultId ? "The vault these came from does not exist any more." : "There is no vault yet. Make one on the Passwords page."}</p>
      ) : !rows ? (
        slot.error ? (
          <div class="vp-form">
              <p class="error" role="alert">{slot.error}</p>
              <button type="button" class="btn secondary" onClick={() => location.reload()}>Try again</button>
          </div>
        ) : (
        <form class="vp-form" onSubmit={unlock}>
          {!vaultId && slots.length > 1 ? (
            <label class="field">
              <span>Vault</span>
              <select value={slotId} onChange={(e) => (setSlotId(e.currentTarget.value), setError(""))}>
                {slots.map((s) => (
                  <option key={s.id} value={s.id}>{s.name}</option>
                ))}
              </select>
            </label>
          ) : (
            <p><strong>{slot.name}</strong></p>
          )}
          <label class="field">
            <span>Master password</span>
            <input type="password" autoComplete="off" value={password} onInput={(e) => setPassword(e.currentTarget.value)} />
          </label>
          <label class="field">
            <span>Keyfile (if the vault has one; it stays in your browser)</span>
            <input
              type="file"
              onChange={async (e) => {
                const file = e.currentTarget.files?.[0];
                const bytes = file ? new Uint8Array(await file.arrayBuffer()) : null;
                if (alive.current) keyfile.current = bytes;
              }}
            />
          </label>
          <div class="btn-row">
            <button type="submit" class="btn" disabled={busy}>{busy ? "Opening…" : "Unlock"}</button>
          </div>
        </form>
        )
      ) : !entry ? (
        <>
          <label class="field">
            <span>Search</span>
            <input type="search" autoComplete="off" value={query} onInput={(e) => setQuery(e.currentTarget.value)} />
          </label>
          {!found?.length ? (
            <p>No entry matches.</p>
          ) : (
            <ul class="vp-list">
              {found.map((r) => (
                <li key={r.id}>
                  <button type="button" class="vp-row" onClick={() => (setChosen(r.id), setError(""))}>
                    <span>{r.title || "(no title)"}</span>
                    <small>{r.username}</small>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </>
      ) : (
        <>
          <p>Which field of <strong>{text(entry.fields.get("Title")) || "(no title)"}</strong>?</p>
          <ul class="vp-list">
            {fieldsOf(entry).map((f) => (
              <li key={f.field}>
                <button type="button" class="vp-row" onClick={() => take(f.field)}>
                  <span>{f.label}</span>
                </button>
              </li>
            ))}
          </ul>
          {!fieldsOf(entry).length && <p>This entry has nothing that can be used.</p>}
          <div class="btn-row">
            <button type="button" class="btn secondary" onClick={() => setChosen("")}>Back</button>
          </div>
        </>
      )}
    </div>
  );
}

function open(server: string, vaultId: string, links: Record<string, VaultRef> | null) {
  return ask<Picked | Record<string, string> | null>("Pick from Passwords", (close) => (
    <VaultWindow server={server} vaultId={vaultId} links={links} done={close} />
  ));
}

/** Let the person choose one value, for a stack on `server` or ("") for a field; null when they closed the window. */
export async function pickFromVault(server: string): Promise<Picked | null> {
  return ((await open(server, "", null)) as Picked | null | undefined) ?? null;
}

/** Fresh values of linked settings, unlocking each vault once; null when closed. All of them or none. */
export async function readFromVault(server: string, links: Record<string, VaultRef>): Promise<Record<string, string> | null> {
  const out: Record<string, string> = {};
  for (const vault of new Set(Object.values(links).map((r) => r.vault))) {
    const some = Object.fromEntries(Object.entries(links).filter(([, r]) => r.vault === vault));
    const got = (await open(server, vault, some)) as Record<string, string> | null | undefined;
    if (!got) return null;
    Object.assign(out, got);
  }
  return out;
}
