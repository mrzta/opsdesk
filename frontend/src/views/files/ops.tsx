// What the file explorer does in every store: the clipboard, dragging, pasting, uploading, deleting. Kept outside the
// page component so a copy or an upload carries on (and can still ask) while you look elsewhere.
import { useEffect, useRef, useState } from "preact/hooks";
import { ApiFailure, download, send, sendPiece, zipFile } from "../../api";
import { ask } from "../../modal";
import { startTask } from "../../progress";
import { follow } from "../../transfers";
import { bytes } from "../../format";
import { errMessage, op } from "../network/common";

/** A store: this server's files, one SFTP connection or one S3 bucket. */
export type Spot = { kind: "local" | "sftp" | "s3" | "app"; cid: string; bucket: string };
export type Place = Spot & { prefix: string }; // prefix: the folder, with its slash
export type Picked = Spot & { items: string[] };
type Choice = "replace" | "skip" | "keep";

const enc = encodeURIComponent;
export const sameSpot = (a: Spot, b: Spot) => a.kind === b.kind && a.cid === b.cid && a.bucket === b.bucket;
export function hrefOf(s: Spot, prefix = ""): string {
  if (s.kind === "s3") return `/app/files/s3/${enc(s.cid)}/b/${enc(s.bucket)}${prefix ? `?prefix=${enc(prefix)}` : ""}`;
  const branch = s.kind === "sftp" ? `sftp/${enc(s.cid)}` : s.kind === "app" ? `app/${enc(s.cid)}` : "local";
  return `/app/files/${branch}${prefix ? `?path=${enc(prefix)}` : ""}`;
}
/** Where one file is read from: to save it, or to show it in the page. */
export function fileUrl(s: Spot, id: string, what: "download" | "preview"): string {
  if (s.kind === "s3") return `/api/v1/files/s3/${enc(s.cid)}/${enc(s.bucket)}${what === "preview" ? "/preview" : ""}?key=${enc(id)}`;
  const branch = s.kind === "sftp" ? `sftp/${enc(s.cid)}` : s.kind === "app" ? `app/${enc(s.cid)}` : "local";
  return `/api/v1/files/${branch}/${what}?path=${enc(id)}`;
}
function uploadTo(to: Place): [string, FormData] {
  const body = new FormData();
  body.append(to.kind === "s3" ? "prefix" : "path", to.prefix);
  const route = to.kind === "s3"
    ? `s3/${enc(to.cid)}/${enc(to.bucket)}`
    : to.kind === "sftp"
      ? `sftp/${enc(to.cid)}/upload`
      : to.kind === "app"
        ? `app/${enc(to.cid)}/upload`
        : "local/upload";
  return [route, body];
}
/** Copy one piece of text. The Clipboard API first, then the selection copy a WebView may need. */
export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall through to the selection copy.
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

export const nameOf = (item: string) => item.replace(/\/$/, "").split("/").pop() || item;
export const parentOf = (item: string) => item.replace(/[^/]*\/?$/, "");
export const count = (n: number, what: string) => `${n} ${what}${n === 1 ? "" : "s"}`;
const label = (items: string[]) => (items.length === 1 ? nameOf(items[0]) : count(items.length, "item"));

let clip: (Picked & { cut: boolean }) | null = null;
let dragged: Picked | null = null;
const listeners = new Set<() => void>();

export function setClip(c: typeof clip) {
  clip = c;
  listeners.forEach((l) => l());
}
export function useClip() {
  const [, tick] = useState(0);
  useEffect(() => {
    const on = () => tick((n) => n + 1);
    listeners.add(on);
    return () => void listeners.delete(on);
  }, []);
  return clip;
}
export const setDragged = (d: Picked | null) => void (dragged = d);
export const getDragged = () => dragged;

/** Tell every open list and the folder tree that something changed. */
export const changed = () => dispatchEvent(new Event("files-changed"));
export function useChanged(fn: () => void) {
  const ref = useRef(fn);
  ref.current = fn;
  useEffect(() => {
    const on = () => ref.current();
    addEventListener("files-changed", on);
    return () => removeEventListener("files-changed", on);
  }, []);
}

/** Like Windows: within one store a drag moves, to another it copies; Ctrl copies, Shift moves. */
export function dragMoves(e: DragEvent, to: Place): boolean {
  if (e.ctrlKey || e.metaKey) return false;
  return e.shiftKey || (!!dragged && sameSpot(dragged, to));
}

function askConflict(names: string[], total: number): Promise<Choice | undefined> {
  return ask<Choice>(total === 1 ? "This file is already there" : "Some files are already there", (close) => (
    <>
      <p>{total === 1 ? <strong>{nameOf(names[0])}</strong> : `${total} files with the same names are in the destination:`}</p>
      {total > 1 && (
        <ul>
          {names.slice(0, 8).map((n) => <li key={n}>{nameOf(n)}</li>)}
          {total > 8 && <li>and {total - 8} more</li>}
        </ul>
      )}
      <div class="btn-row">
        <button type="button" class="btn" onClick={() => close("replace")}>Replace</button>
        <button type="button" class="btn secondary" onClick={() => close("skip")}>Skip</button>
        <button type="button" class="btn secondary" onClick={() => close("keep")}>Keep both</button>
      </div>
    </>
  ));
}

/** A file that was replaced is saved, but not everything of the old one's owner or permissions could be kept. */
function sayKept(notes: string[]) {
  const said = notes.filter(Boolean);
  if (!said.length) return;
  void ask<void>("Saved. Please note", (close) => (
    <>
      {said.map((n) => <p key={n}>{n}</p>)}
      <div class="btn-row dk-actions"><button type="button" class="btn dk-btn" onClick={() => close()}>OK</button></div>
    </>
  ));
}

type Pasted = { done: boolean; files: number; skipped: number; conflicts: string[]; conflict_count: number; links: number; transfer: string };

/** Copy or move into a folder. Name clashes are asked about once; then the server does the work in its
 * queue, so closing the tab changes nothing, and the tray follows it. */
export async function paste(from: Picked, to: Place, move: boolean) {
  const same = sameSpot(from, to);
  const items = move && same ? from.items.filter((i) => parentOf(i) !== to.prefix) : from.items;
  if (!items.length) return;
  const cut = move && clip?.cut ? clip : null; // forgotten only once it is really being moved
  const forget = () => cut && clip === cut && setClip(null);
  const go = (on_conflict: string) =>
    op<Pasted>("files.paste", { kind: from.kind, cid: from.cid, bucket: from.bucket, items, dest_kind: to.kind, dest_cid: to.cid, dest_bucket: to.bucket, dest_path: to.prefix, move, on_conflict });
  try {
    let r = await go("ask");
    if (!r.done) {
      const said = await askConflict(r.conflicts, r.conflict_count);
      if (!said) return;
      r = await go(said);
    }
    forget();
    if (r.transfer)
      follow(r.transfer, (t) => {
        changed();
        sayKept([(t as { note?: string }).note ?? ""]);
      });
  } catch (e) {
    startTask(`${move ? "Moving" : "Copying"} ${label(items)}`).fail(errMessage(e));
  } finally {
    changed();
  }
}

export type Up = { file: File; path: string };

/** Files dropped from the computer, with folders walked. */
export async function dropped(dt: DataTransfer): Promise<Up[]> {
  const entries = [...dt.items].map((i) => i.webkitGetAsEntry?.()).filter((e): e is FileSystemEntry => !!e);
  if (!entries.length) return [...dt.files].map((file) => ({ file, path: file.name }));
  const out: Up[] = [];
  async function walk(e: FileSystemEntry, at: string) {
    if (e.isFile) {
      const file = await new Promise<File>((ok, no) => (e as FileSystemFileEntry).file(ok, no));
      out.push({ file, path: at + e.name });
      return;
    }
    const reader = (e as FileSystemDirectoryEntry).createReader();
    for (;;) {
      const some = await new Promise<FileSystemEntry[]>((ok, no) => reader.readEntries(ok, no));
      if (!some.length) return;
      for (const s of some) await walk(s, `${at}${e.name}/`);
    }
  }
  for (const e of entries) await walk(e, "");
  return out;
}

// A piece that failed on the way is sent again after these pauses (seconds): over three minutes in all,
// so a connection that drops for half a minute changes nothing.
const PAUSES = [1, 2, 4, 8, 15, 30, 30, 30, 30, 30];
const BIG = 64e6; // one file this large at a time; smaller ones go up to three at once

/** A pause that ends early when the network is back. */
const wait = (s: number, signal: AbortSignal) =>
  new Promise<void>((ok, no) => {
    const off = () => (clearTimeout(t), removeEventListener("online", go), signal.removeEventListener("abort", stop));
    const go = () => (off(), ok());
    const stop = () => (off(), no(new ApiFailure(0, { code: "stopped", message: "The upload was stopped." })));
    const t = setTimeout(go, s * 1000);
    addEventListener("online", go);
    signal.addEventListener("abort", stop);
  });
// No answer at all (status 0: offline, not reachable, too slow) or the server busy: worth another try.
const passing = (e: unknown) => e instanceof TypeError || e instanceof ApiFailure && (e.status === 0 ? e.error.code !== "stopped" : e.status === 409 || e.status === 408 || e.status === 429 || (e.status >= 500 && e.status !== 507));

/** Ask the server something, again after a pause when the connection is down. */
async function sure<T>(ask: () => Promise<T>, signal: AbortSignal, paused: () => void): Promise<T> {
  for (let i = 0; ; i++) {
    try {
      return await ask();
    } catch (e) {
      if (signal.aborted || !passing(e) || i >= PAUSES.length) throw e;
      paused();
      await wait(PAUSES[i], signal);
    }
  }
}

/** One file, in pieces each stored where it goes. Two pieces are on the way at once; a failed one is
 * sent again from what the server says it has. `ids` keeps the session for "Try again". */
async function uploadOne(to: Place, u: Up, ids: Map<Up, string>, stored: (n: number) => void, paused: () => void, signal: AbortSignal) {
  const size = u.file.size;
  type Got = { id: string; have: number; piece: number };
  const status = (id: string) => sure(() => op<Got>("files.upload_status", { id }, true), signal, paused);
  const known = ids.get(u);
  let got = known
    ? await status(known).catch((e) => {
        if (e instanceof ApiFailure && e.error.code === "not_found") return null; // forgotten: from the start
        throw e;
      })
    : null;
  got ??= await sure(() => op<Got>("files.upload_start", { kind: to.kind, cid: to.cid, bucket: to.bucket, path: to.prefix, name: u.path, size }, true), signal, paused);
  const { id, piece } = got;
  let have = got.have;
  ids.set(u, id);
  stored(have);
  let tries = 0;
  while (have < size) {
    try {
      const at = [have, have + piece].filter((o) => o < size);
      const sent = await Promise.allSettled(
        at.map((o) =>
          sendPiece(id, o, u.file.slice(o, Math.min(size, o + piece)), signal).then((n) => {
            have = Math.max(have, n);
            stored(have);
            tries = 0;
          }),
        ),
      );
      const bad = sent.find((r) => r.status === "rejected");
      if (bad) throw (bad as PromiseRejectedResult).reason;
    } catch (e) {
      if (signal.aborted || !passing(e) || tries >= PAUSES.length) throw e;
      paused();
      await wait(PAUSES[tries++], signal);
      have = (await status(id)).have;
      stored(have);
    }
  }
  const end = await sure(() => op<{ note?: string }>("files.upload_finish", { id }, true), signal, paused);
  ids.delete(u);
  return end.note ?? "";
}

export async function uploadInto(to: Place, ups: Up[], ids = new Map<Up, string>(), asked = false) {
  if (!ups.length) return;
  const abort = new AbortController();
  let stopped = false;
  const title = ups.length === 1 ? nameOf(ups[0].path) : count(ups.length, "file");
  const task = startTask(`Uploading ${title}`, { unit: "bytes", detail: asked ? "" : "Checking the folder", cancel: () => ((stopped = true), abort.abort()) });
  let left = ups;
  if (!asked) {
    try {
      const taken: Record<string, string> = {};
      for (let i = 0; i < ups.length; i += 500) {
        if (abort.signal.aborted) return task.finish("Upload stopped");
        Object.assign(taken, await namesTaken(to, ups.slice(i, i + 500).map((u) => u.path)));
      }
      if (abort.signal.aborted) return task.finish("Upload stopped");
      const there = Object.keys(taken);
      if (there.length) {
        const said = await askConflict(there, there.length);
        if (!said || abort.signal.aborted) return task.remove();
        if (said === "skip") left = left.filter((u) => !(u.path in taken));
        if (said === "keep") left = left.map((u) => ({ ...u, path: taken[u.path] ?? u.path }));
      }
      if (!left.length) return task.finish("Nothing to upload: every file was skipped");
    } catch (e) {
      if (abort.signal.aborted) return task.finish("Upload stopped");
      return task.fail(errMessage(e), () => void uploadInto(to, ups));
    }
  }
  const total = left.reduce((n, u) => n + u.file.size, 0);
  const n = left.length;
  const have = new Map<Up, number>();
  const done = new Set<Up>();
  const show = () => {
    let sum = 0;
    have.forEach((v) => (sum += v));
    const doing = left.filter((u) => have.has(u) && !done.has(u));
    task.update({ done: sum, detail: `${doing.length === 1 ? nameOf(doing[0].path) : ""}${n > 1 ? `${doing.length === 1 ? " · " : ""}file ${Math.min(n, done.size + 1)} of ${n}` : ""}` });
  };
  task.update({ total: total || 1, detail: "" });
  const notes: string[] = [];
  const bigs = left.filter((u) => u.file.size >= BIG);
  const smalls = left.filter((u) => u.file.size < BIG);
  async function lane(takesBig: boolean) {
    for (;;) {
      const u = (takesBig && bigs.shift()) || smalls.shift();
      if (!u || abort.signal.aborted) return;
      try {
        notes.push(await uploadOne(to, u, ids, (b) => (have.set(u, b), show()), () => task.update({ detail: "Connection lost. It carries on by itself" }), abort.signal));
      } catch (e) {
        abort.abort(); // stop sibling lanes immediately instead of waiting for retries
        throw e;
      }
      done.add(u);
      show();
    }
  }
  try {
    const lanes = [lane(true), lane(false), lane(false)];
    const out = await Promise.allSettled(lanes);
    const bad = out.find((r): r is PromiseRejectedResult => r.status === "rejected");
    if (bad) throw bad.reason;
    task.finish(`Uploaded ${title === count(ups.length, "file") ? count(n, "file") : title}`);
  } catch (e) {
    abort.abort(); // the other lanes stop too
    const rest = left.filter((u) => !done.has(u));
    if (stopped) {
      // Tidying only: the server also forgets unfinished uploads by itself.
      for (const id of ids.values()) void op("files.upload_abort", { id }, true).catch(() => {});
      task.finish(done.size ? `Upload stopped: ${done.size} of ${n} files were uploaded` : "Upload stopped");
    } else task.fail(`${errMessage(e)}${done.size ? ` ${done.size} of ${n} files were uploaded.` : ""}`, () => void uploadInto(to, rest, ids, true));
  } finally {
    changed();
    sayKept(notes);
  }
}

/** Which of these names are already in the folder, each with a free name to use instead. */
const namesTaken = async (to: Place, names: string[]) =>
  (await op<{ taken: Record<string, string> }>("files.names_taken", { ...to, path: to.prefix, prefix: undefined, names }, true)).taken;

/** Make a new empty file. An existing one is never replaced: the folder is asked first (the list on the
 *  page may be old or partial), and the server refuses too. */
export async function createFile(to: Place, name: string) {
  if (name in (await namesTaken(to, [name]))) throw new Error(`${name} is already in this folder.`);
  await saveFile(to, name, "", true);
}

/** Write a small text file: a new one, or an edited one over the old. */
export async function saveFile(to: Place, name: string, text: string, newOnly = false) {
  const [url, body] = uploadTo(to);
  if (newOnly) body.append("new_only", "1");
  body.append("files", new File([text], name, { type: "text/plain" }), name);
  const r = await send<{ note?: string }>(url, body, () => {}, new AbortController().signal);
  changed();
  sayKept([r?.note ?? ""]);
}

/** Several files or a folder as one zip, with progress. A very big one is left to the browser, which
 *  can write it to the disk as it arrives. */
export async function saveZip(from: Picked) {
  const fields = { kind: from.kind, cid: from.cid, bucket: from.bucket, items: JSON.stringify(from.items) };
  const abort = new AbortController();
  const task = startTask(`Zipping ${label(from.items)}`, { unit: "bytes", detail: "Reading the folders", cancel: () => abort.abort() });
  // A phone's WebView has far less memory for a made Blob: big zips stream straight to the download instead.
  const phone = /Android/i.test(navigator.userAgent || "") || window.matchMedia("(max-width: 600px)").matches;
  try {
    const file = await zipFile(fields, phone ? 32e6 : 500e6, (done, total) => task.update({ done, total: total || 1, detail: "" }), abort.signal);
    if (!file) {
      await download("zip", fields);
      return task.finish("Your browser is saving the zip: it shows the progress");
    }
    const a = document.createElement("a");
    a.href = URL.createObjectURL(file.blob);
    a.download = file.name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
    task.finish(`Saved ${file.name} (${bytes(file.blob.size)})`);
  } catch (e) {
    if (abort.signal.aborted) task.finish("Download stopped");
    else task.fail(errMessage(e), () => void saveZip(from));
  }
}

/** Ask with the real count and size, then delete. Resolves true when it was done. */
export async function remove(from: Picked, versioned: boolean): Promise<boolean> {
  const yes = await ask<boolean>(`Delete ${label(from.items)}?`, (close) => <DeleteBody from={from} versioned={versioned} close={close} />);
  if (!yes) return false;
  const task = startTask(`Deleting ${label(from.items)}`);
  try {
    const r = await op<{ files: number }>("files.delete", from, true);
    task.finish(`Deleted ${label(from.items)}${r.files > 1 ? ` (${r.files} files)` : ""}`);
    return true;
  } catch (e) {
    task.fail(errMessage(e));
    return false;
  } finally {
    changed();
  }
}

export function useSize(from: Picked) {
  const [size, setSize] = useState<{ files: number; bytes: number } | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let live = true;
    setSize(null);
    setError("");
    op<{ files: number; bytes: number }>("files.size", from, true).then((r) => live && setSize(r), (e) => live && setError(errMessage(e)));
    return () => void (live = false);
  }, [from.kind, from.cid, from.bucket, from.items.join("\n")]);
  return { size, error };
}

function DeleteBody({ from, versioned, close }: { from: Picked; versioned: boolean; close: (v?: boolean) => void }) {
  const { size, error } = useSize(from);
  return (
    <>
      <p role="status">{error || (size ? `${count(size.files, "file")}, ${bytes(size.bytes)}.` : "Counting the files…")}</p>
      <p>{from.kind === "s3" && versioned ? "This bucket has versioning on, so the old versions stay under Versions." : "There is no recycle bin: this can't be undone."}</p>
      <div class="btn-row">
        <button type="button" class="btn danger" disabled={!size && !error} onClick={() => close(true)}>Delete</button>
        <button type="button" class="btn secondary" autoFocus onClick={() => close()}>Cancel</button>
      </div>
    </>
  );
}
