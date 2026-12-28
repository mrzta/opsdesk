// Client for /api/v1: one call per core operation, the CSRF token from /api/v1/session.
// Every failure becomes an ApiFailure in plain words; reads have a time limit and one quiet retry,
// writes are never repeated by themselves.
import { decode } from "./router";
import { startTask, track } from "./progress";

// Extra fields a refusal carries (for example `record` on a 409 changed answer) stay on the error.
export type ApiError = { code: string; message: string; [key: string]: unknown };
export class ApiFailure extends Error {
  /** Status 0: no answer at all (offline, not reachable, timed out, stopped). */
  constructor(public status: number, public error: ApiError, public write = false) {
    const message = typeof error?.message === "string" && error.message.trim() ? error.message : SAY.server;
    super(message);
    this.name = "ApiFailure";
    this.error = { ...error, code: error?.code || "failed", message };
  }
}

export type Session = { user: string; csrf: string; app_version: string; api_version: number; vpn_ready: boolean };

/** What people read when something fails, in one place. */
export const SAY = {
  offline: "You are offline. Check the network connection, then try again.",
  unreachable: "The server is not answering. Check that OpsDesk is running and that you are connected, then try again.",
  timeout: "The server took too long to answer. Try again in a moment.",
  timeoutWrite: "The server took too long to answer. The change may still be going on: look again before you repeat it.",
  signedOut: "You are signed out. Sign in again.",
  tooMany: "Too many requests at once. Wait a moment, then try again.",
  server: "Something went wrong on the server. Try again in a moment.",
  refused: "The server refused this request. Reload the page and try again.",
  unreadable: "The server sent an answer this page cannot read. Reload the page and try again.",
  stopped: "Stopped.",
  page: "Something went wrong in this page. Try again, or reload the page.",
};

const READ_MS = 45_000;
const LONG_MS = 5 * 60_000;
const WRITE_MS = 5 * 60_000;
const LONG_WRITE_MS = 30 * 60_000;
// Reads that ask other machines or search a lot: a short limit would cut them off.
const SLOW_READS = new Set([
  "patching.dryrun", "files.search", "files.size", "files.list", "security.cves", "services.find_apps", "mounts.browse",
  "mounts.plan", "mounts.drives", "docker.logs", "proxmox.task_log", "proxmox.content", "dns.lookup", "services.dns_lookup",
  "security.lookup", "registry.repo", "ai.report", "ai.report_markdown", "backups.preview", "home.look",
  "backup_plans.look", "backup_plans.suggest", "backup_plans.list", "backup_plans.copies",
]);
// Writes that run for minutes on purpose: updates, AI, backups, machines being set up, certificates.
const LONG_WRITES = /^(patching|proxmox|ai|ask|explain|agent|backups|backup_plans|mounts|docker\.stack|registry|online|cloudflare|domains|server|files\.(paste|upload)|dns\.lists_update|updates|security\.(ai_|fix)|services\.(try|find_apps|check))/;

let csrf = "";
let me: Session | null = null;
let answered = false;

/** The last session the server confirmed, or null while signed out or not yet known. */
export const currentSession = () => me;
/** The server has answered a request of this session, and has not signed it out since. */
export const signedIn = () => answered;

/** Inside the Windows app, which has a sign-in screen of its own. */
export const IN_APP = location.pathname.startsWith("/desktop/");
export const SIGNED_OUT = "opsdesk:signed-out";

/** The session is over: the sign-in page, or in the Windows app its own screen over the same place. */
/** An AI plan names what is wrong on a server: it does not stay in the browser after signing out. */
export function forgetPlans() {
  try {
    for (const store of [sessionStorage, localStorage])
      for (const k of Object.keys(store)) if (k.startsWith("opsdesk-ai-server-plan:")) store.removeItem(k);
  } catch {
    // private mode keeps nothing
  }
}
let held = false;
/** While a last message is being read (the password was changed), don't leave the page for the sign-in. */
export const holdSignOut = (on: boolean) => void (held = on);

export function signedOut() {
  if (held) return;
  me = null;
  answered = false;
  forgetPlans();
  if (IN_APP) dispatchEvent(new Event(SIGNED_OUT));
  else location.assign("/login");
}

const failed = (code: string, message: string, write = false, status = 0) => new ApiFailure(status, { code, message }, write);

/** No answer at all: say whether this computer is offline, the server is silent or it was too slow. */
export function noAnswer(timedOut: boolean, write = false): ApiFailure {
  if (timedOut) return failed("timeout", write ? SAY.timeoutWrite : SAY.timeout, write);
  if (navigator.onLine === false) return failed("offline", SAY.offline, write);
  return failed("unreachable", SAY.unreachable, write);
}

/** An answer that is not a success, as plain words: the server's own refusal, or what kind of failure it was. */
export function refusal(status: number, body: unknown, requestId: string | null, write = false): ApiFailure {
  const b = (body && typeof body === "object" ? body : {}) as { error?: unknown; request_id?: unknown; message?: unknown };
  const e = b.error;
  const ref = String((e && typeof e === "object" && (e as { request_id?: unknown }).request_id) || b.request_id || requestId || "");
  if (status === 401) return failed("login_required", SAY.signedOut, write, 401);
  if (status === 429) {
    const said = e && typeof e === "object" ? (e as ApiError) : null;
    return new ApiFailure(429, { ...(said ?? {}), code: said?.code || "too_many", message: said?.message || SAY.tooMany }, write);
  }
  // The server's own words, written for people: kept as they are, with the reference of a server error.
  if (e && typeof e === "object" && typeof (e as ApiError).message === "string" && (e as ApiError).message) {
    const err = e as ApiError;
    return new ApiFailure(status, { ...err, ...(ref && status >= 500 ? { request_id: ref } : {}) }, write);
  }
  if (status >= 500 || status === 0) {
    const message = ref ? `${SAY.server} If it keeps happening, the server log has the details under reference ${ref}.` : SAY.server;
    return new ApiFailure(status, { code: "server_error", message, request_id: ref }, write);
  }
  if (typeof e === "string" && e.trim()) return failed("refused", e.trim(), write, status);
  if (typeof b.message === "string" && b.message.trim()) return failed("refused", b.message.trim(), write, status);
  if (status >= 200 && status < 300) return failed("bad_response", SAY.unreadable, write, status);
  return failed("refused", SAY.refused, write, status);
}

async function parse<T>(r: Response, write = false): Promise<T> {
  if (r.status === 401) {
    signedOut();
    throw refusal(401, null, null, write);
  }
  const body = await r.json().catch(() => null);
  if (!body || body.ok !== true) throw refusal(r.status, body, r.headers.get("X-Request-Id"), write);
  answered = true;
  return body.result as T;
}

/** One fetch with a time limit (0: none), its answer read inside it. Every failure is an ApiFailure. */
export async function request<T>(url: string, init: RequestInit, ms: number, write: boolean, take: (r: Response) => Promise<T> = (r) => parse<T>(r, write)): Promise<T> {
  const stop = new AbortController();
  let timedOut = false;
  const timer = ms ? setTimeout(() => ((timedOut = true), stop.abort()), ms) : 0;
  const outer = init.signal;
  const pass = () => stop.abort();
  outer?.addEventListener("abort", pass, { once: true });
  if (outer?.aborted) stop.abort();
  try {
    return await take(await fetch(url, { credentials: "same-origin", ...init, signal: stop.signal }));
  } catch (e) {
    if (e instanceof ApiFailure) throw e;
    if (outer?.aborted && !timedOut) throw failed("stopped", SAY.stopped, write);
    throw noAnswer(timedOut, write);
  } finally {
    clearTimeout(timer);
    outer?.removeEventListener("abort", pass);
  }
}

/** A refusal read from an answer that is not a success (its body may be JSON or nothing). */
export async function refused(r: Response, write = false): Promise<ApiFailure> {
  if (r.status === 401) signedOut();
  return refusal(r.status, await r.json().catch(() => null), r.headers.get("X-Request-Id"), write);
}

/** A file or blob from /api/v1/files with the same time limits and plain words as the operations. `ok` lists
 * the statuses the caller reads itself (a refusal otherwise). */
export function fetchRaw<T>(url: string, init: RequestInit, take: (r: Response) => Promise<T>, ok: number[] = []): Promise<T> {
  const write = !!init.method && init.method !== "GET";
  return request<T>(url, { cache: "no-store", ...init }, write ? WRITE_MS : LONG_MS, write, async (r) => {
    if (!r.ok && !ok.includes(r.status)) throw await refused(r, write);
    return take(r);
  });
}

const pause = (ms: number) => new Promise((ok) => setTimeout(ok, ms));
/** Only a read that got no answer, or a gateway's "not now", is asked again. */
const again = (e: unknown) => e instanceof ApiFailure && (e.error.code === "unreachable" || e.status === 502 || e.status === 503 || e.status === 504);

/** A read, once more after a short pause when the first try got no answer. */
async function readTwice<T>(url: string, ms: number): Promise<T> {
  const get = () => request<T>(url, { headers: { Accept: "application/json" } }, ms, false);
  try {
    return await get();
  } catch (e) {
    if (!again(e)) throw e;
    await pause(1500);
    return get();
  }
}

export async function session(): Promise<Session> {
  const s = await readTwice<Session>("/api/v1/session", READ_MS);
  csrf = s.csrf;
  me = s;
  return s;
}

/** A read operation: GET with query parameters. */
export async function read<T>(op: string, input: Record<string, string | number | boolean> = {}): Promise<T> {
  const q = new URLSearchParams(Object.entries(input).map(([k, v]) => [k, String(v)]));
  const url = `/api/v1/ops/${encodeURIComponent(op)}${q.size ? `?${q}` : ""}`;
  return readTwice<T>(url, SLOW_READS.has(op) ? LONG_MS : READ_MS);
}

/** Any operation, as POST with a JSON body. It shows as in progress unless it is `quiet`. Never sent twice. */
export async function call<T>(op: string, input: Record<string, unknown> = {}, quiet = false): Promise<T> {
  const end = track(quiet || op.startsWith("terminal."));
  try {
    if (!csrf) await session();
    return await request<T>(
      `/api/v1/ops/${encodeURIComponent(op)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify(input),
      },
      LONG_WRITES.test(op) ? LONG_WRITE_MS : WRITE_MS,
      true,
    );
  } finally {
    end();
  }
}

/** Send files to /api/v1/files/<path> (a backup, objects for S3). */
export async function upload<T>(path: string, files: Record<string, File[]>, fields: Record<string, string> = {}): Promise<T> {
  if (!csrf) await session();
  const body = new FormData();
  for (const [k, v] of Object.entries(fields)) body.append(k, v);
  for (const [k, list] of Object.entries(files)) for (const f of list) body.append(k, f);
  const all = Object.values(files).flat();
  const what = all.length === 1 ? all[0].name : `${all.length} files`;
  const stop = new AbortController();
  const task = startTask(`Uploading ${what}`, { unit: "bytes", cancel: () => stop.abort() });
  try {
    const r = await send<T>(path, body, (done, total) => task.update({ done, total, detail: done >= total ? "Saving on the server" : "" }), stop.signal);
    task.finish(`Uploaded ${what}`);
    return r;
  } catch (e) {
    task.remove(); // the page shows the error where the upload was started
    throw e;
  }
}

const PIECE_MS = 5 * 60_000;

/** An XMLHttpRequest's answer as a Response, with its request id, for parse(). */
function answer(x: XMLHttpRequest): Response {
  const rid = x.getResponseHeader("X-Request-Id");
  return new Response(x.responseText || null, { status: x.status || 502, headers: rid ? { "X-Request-Id": rid } : {} });
}

/** One form post with upload progress, which fetch does not report. */
export async function send<T>(path: string, body: FormData, onProgress: (done: number, total: number) => void, signal: AbortSignal): Promise<T> {
  if (signal.aborted) throw failed("stopped", "The upload was stopped.", true);
  if (!csrf) await session();
  if (signal.aborted) throw failed("stopped", "The upload was stopped.", true);
  return new Promise<T>((resolve, reject) => {
    const x = new XMLHttpRequest();
    const fail = (code: string, message: string) => reject(failed(code, message, true));
    x.open("POST", `/api/v1/files/${path}`);
    x.setRequestHeader("X-CSRF-Token", csrf);
    x.upload.onprogress = (e) => onProgress(e.loaded, e.total);
    x.onload = () => parse<T>(answer(x), true).then(resolve, reject);
    x.onerror = () => fail("offline", "The connection dropped during the upload. Try again.");
    x.onabort = () => fail("stopped", "The upload was stopped.");
    const stop = () => x.abort();
    signal.addEventListener("abort", stop);
    x.onloadend = () => signal.removeEventListener("abort", stop); // one signal serves every piece of a file
    x.send(body); // no time limit: a large backup may take long, and the person can stop it
  });
}

/** One piece of an upload (files.upload_start), sent raw; resolves to the bytes the server has stored.
 * A piece that can't follow on is refused with `have` in the error. */
export async function sendPiece(id: string, offset: number, piece: Blob, signal: AbortSignal): Promise<number> {
  if (signal.aborted) throw failed("stopped", "The upload was stopped.", true);
  if (!csrf) await session();
  if (signal.aborted) throw failed("stopped", "The upload was stopped.", true);
  return new Promise<number>((resolve, reject) => {
    const x = new XMLHttpRequest();
    const fail = (code: string, message: string) => reject(failed(code, message, true));
    x.open("POST", `/api/v1/files/upload/${encodeURIComponent(id)}?offset=${offset}`);
    x.setRequestHeader("X-CSRF-Token", csrf);
    x.setRequestHeader("Content-Type", "application/octet-stream");
    x.timeout = PIECE_MS;
    x.onload = () => parse<{ have: number }>(answer(x), true).then((r) => resolve(r.have), reject);
    x.onerror = () => fail("offline", "The connection dropped during the upload.");
    x.ontimeout = () => fail("timeout", "The server took too long to store a piece of the file.");
    x.onabort = () => fail("stopped", "The upload was stopped.");
    const stop = () => x.abort();
    signal.addEventListener("abort", stop);
    x.onloadend = () => signal.removeEventListener("abort", stop); // one signal serves every piece of a file
    x.send(piece);
  });
}

/** Fetch a zip of files with progress; null when it holds more than `most` bytes. */
export async function zipFile(fields: Record<string, string>, most: number, onProgress: (done: number, total: number) => void, signal: AbortSignal): Promise<{ name: string; blob: Blob } | null> {
  if (!csrf) await session();
  // No time limit: the person sees the progress and can stop it.
  return request("/api/v1/files/zip", { method: "POST", headers: { "X-CSRF-Token": csrf }, body: new URLSearchParams(fields), signal }, 0, false, async (r) => {
    if (!r.ok || !r.body) {
      await parse(r);
      throw refusal(r.status, null, r.headers.get("X-Request-Id"));
    }
    const total = Number(r.headers.get("X-Files-Bytes") ?? 0);
    if (total > most) {
      void r.body.cancel().catch(() => {}); // only stops the transfer: nothing to tell
      return null;
    }
    const parts: BlobPart[] = [];
    let done = 0;
    const reader = r.body.getReader();
    for (;;) {
      const next = await reader.read();
      if (next.done) break;
      parts.push(next.value);
      done += next.value.length;
      onProgress(Math.min(done, total), total);
    }
    const said = /filename\*=UTF-8''([^;]+)|filename="?([^";]+)/i.exec(r.headers.get("Content-Disposition") ?? "");
    return { name: said ? decode(said[1] ?? said[2]) : "files.zip", blob: new Blob(parts, { type: "application/zip" }) };
  });
}

/** Save an answer to a form post as a file: the browser downloads it as it arrives. */
export async function download(path: string, fields: Record<string, string>) {
  if (!csrf) await session();
  const form = document.createElement("form");
  form.method = "post";
  form.action = `/api/v1/files/${path}`;
  form.hidden = true;
  for (const [k, v] of Object.entries({ ...fields, csrf })) {
    const i = document.createElement("input");
    i.type = "hidden";
    i.name = k;
    i.value = v;
    form.append(i);
  }
  document.body.append(form);
  form.submit();
  form.remove();
}

/** Save text made in the page as a file. */
export function saveText(name: string, text: string, type = "text/csv") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
