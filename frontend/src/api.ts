// Client for /api/v1: one call per core operation, the CSRF token from /api/v1/session.
// Every failure becomes an ApiFailure in plain words; reads have a time limit and one quiet retry,
// writes are never repeated by themselves.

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

export type Session = {
  user: string;
  csrf: string;
  app_version: string;
  api_version: number;
  vpn_ready: boolean;
  /** False: this account has no second factor yet, and opens nothing before it has. */
  two_factor: boolean;
  /** Where browsers trust this server, or "": then people take the address of this page. */
  address: string;
};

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
const WRITE_MS = 5 * 60_000;
let csrf = "";
let me: Session | null = null;
let answered = false;

/** The last session the server confirmed, or null while signed out or not yet known. */
export const currentSession = () => me;
/** The server has answered a request of this session, and has not signed it out since. */
export const signedIn = () => answered;

/** The session is over: the sign-in page. */
let held = false;
/** While a last message is being read (the password was changed), don't leave the page for the sign-in. */
export const holdSignOut = (on: boolean) => void (held = on);

export function signedOut() {
  if (held) return;
  me = null;
  answered = false;
  location.assign("/login");
}

/** Sign out here, then show the sign-in. No page of the server is opened: it may serve none. */
export async function signOut() {
  const headers = { Accept: "application/json", "X-CSRF-Token": csrf };
  await fetch("/logout", { method: "POST", credentials: "same-origin", redirect: "manual", headers }).catch(() => null);
  signedOut();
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
  return request<T>(url, { cache: "no-store", ...init }, write ? WRITE_MS : READ_MS, write, async (r) => {
    if (!r.ok && !ok.includes(r.status)) throw await refused(r, write);
    return take(r);
  });
}

/** Puts a file that is here with the browser's downloads. */
export function save(file: Blob, name: string) {
  const url = URL.createObjectURL(file);
  Object.assign(document.createElement("a"), { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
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
  return readTwice<T>(url, READ_MS);
}

/** Any operation, as POST with a JSON body. Never sent twice. */
export async function call<T>(op: string, input: Record<string, unknown> = {}): Promise<T> {
  if (!csrf) await session();
  return request<T>(
    `/api/v1/ops/${encodeURIComponent(op)}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(input),
    },
    WRITE_MS,
    true,
  );
}

/** A backup, locked with a password that only the person has. */
export async function lockedBackup(password: string): Promise<{ blob: Blob; name: string }> {
  if (!csrf) await session();
  const init = { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf }, body: JSON.stringify({ password }) };
  return fetchRaw("/api/v1/files/backup/locked", init, async (r) => ({
    blob: await r.blob(), name: /filename="?([^";]+)/.exec(r.headers.get("Content-Disposition") ?? "")?.[1] ?? "opsdesk-backup.tar.gz.locked",
  }));
}

/** Send a backup file. One that is locked needs its password. */
export async function uploadBackup(file: File, password = ""): Promise<string> {
  if (!csrf) await session();
  const body = new FormData();
  body.append("password", password);
  body.append("archive", file);
  const r = await request<{ backup_id: string }>("/api/v1/files/backup", { method: "POST", headers: { "X-CSRF-Token": csrf }, body }, WRITE_MS, true);
  return r.backup_id;
}
