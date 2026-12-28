// Failures nobody caught: logged here in the browser, told to the server quietly (client.report_error),
// and turned into plain words for people. Shared by the web interface and the Windows app's screens.
import { ApiFailure, call, currentSession, IN_APP, SAY, signedIn } from "./api";
import { startTask } from "./progress";

const MOST = 5; // reports per page load
const sent = new Set<string>();
let reporting = false;

/** Quoted text can be something a person typed, and an address after "?" can carry a code: neither leaves the page. */
function clean(text: string, most: number): string {
  return text
    .replace(/(["'`])(?:(?!\1)[^\n]){0,400}\1/g, "$1…$1")
    .replace(/(\b[a-z][\w+.-]*:\/\/[^\s?#)]*|\/[\w./-]*)[?#][^\s)]*/gi, "$1")
    .slice(0, most);
}

/** Tell the server about a failure of the page itself. Quiet: at most 5 per load, never the same twice,
 * never while signed out, and a report that fails is not reported again. */
export function reportProblem(where: string, error: unknown) {
  if (error instanceof ApiFailure) return; // the server knows its own refusals
  const e = error instanceof Error ? error : new Error(typeof error === "string" ? error : "A value that is not an error was thrown");
  console.error(`[opsdesk] ${where}:`, error);
  const message = clean(`${e.name}: ${e.message}`, 300);
  const key = `${where}|${message}`;
  if (reporting || sent.has(key) || sent.size >= MOST || !signedIn()) return;
  sent.add(key);
  reporting = true;
  call("client.report_error", { where: clean(where, 80), message, stack: clean(e.stack ?? "", 2000), version: currentSession()?.app_version ?? "", app: IN_APP ? "app" : "web" }, true)
    .catch(() => {
      // A report that fails is never reported again: the console line above is what remains.
    })
    .finally(() => (reporting = false));
}

const BUGS = [TypeError, ReferenceError, RangeError, SyntaxError, EvalError, URIError];

/** Any caught failure as words a person can read. A failure of the page itself is logged and reported, never shown raw. */
export function failText(e: unknown): string {
  if (e instanceof ApiFailure) return e.message;
  if (e instanceof DOMException) {
    if (e.name === "AbortError") return SAY.stopped;
    if (e.name === "NotAllowedError") return "The browser did not allow this. Try again.";
    if (e.name === "QuotaExceededError") return "The browser's storage is full. Close other tabs or clear site data, then try again.";
  }
  if (e instanceof TypeError && /fetch|network|load failed/i.test(e.message)) return navigator.onLine === false ? SAY.offline : SAY.unreachable;
  if (e instanceof Error && !BUGS.some((t) => e instanceof t) && !(e instanceof DOMException) && e.message.trim()) return e.message; // the page's own words
  reportProblem("caught", e);
  return SAY.page;
}

/** A file of a page that is gone after an update: the browser's words for it differ. */
export const missingPart = (e: unknown) =>
  /dynamically imported module|module script failed|error loading dynamically|Unable to preload CSS|Loading chunk/i.test(String((e as Error)?.message ?? e));

const RELOADED = "opsdesk-reloaded";

/** After an update the old page's files are gone: load the new version, once. False when it was just tried. */
export function reloadOnce(): boolean {
  try {
    if (Date.now() - Number(sessionStorage.getItem(RELOADED) || 0) < 60_000) return false;
    sessionStorage.setItem(RELOADED, String(Date.now()));
  } catch {
    return false; // no storage: never reload by itself, the page shows its message instead
  }
  location.reload();
  return true;
}

let toldAt = 0;
let toldWhat = "";
/** A failure with no place of its own on the page: said in the tray, once for a burst of the same words. */
export function tellFailed(e: unknown, title = "That did not work") {
  if (e instanceof ApiFailure && (e.status === 401 || e.error.code === "stopped")) return;
  const text = failText(e);
  if (text === toldWhat && Date.now() - toldAt < 10_000) return;
  toldWhat = text;
  toldAt = Date.now();
  startTask(title).fail(text);
}

/** Copy to the clipboard; when the browser refuses, say so instead of seeming to have copied. */
export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall through to execCommand fallback for non-HTTPS LAN origins.
  }
  try {
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.append(area);
    area.select();
    const ok = document.execCommand("copy");
    area.remove();
    if (ok) return true;
  } catch {
    // Ignore fallback failure and inform the user below.
  }
  tellFailed(new Error("The browser did not allow copying. Select the text and copy it by hand."), "Not copied");
  return false;
}

let started = false;

/** Catch what nothing else caught, for the whole page. Called once at start. */
export function startCrashReports() {
  if (started) return;
  started = true;
  addEventListener("error", (ev) => {
    if (!(ev instanceof ErrorEvent)) return; // a picture or script that failed to load: not a crash
    if (!ev.error && /^Script error\.?$/.test(ev.message)) return; // from another origin: nothing to read
    if (/^ResizeObserver loop/.test(ev.message)) return; // the browser put one size check off to the next picture: nothing broke
    reportProblem("window", ev.error ?? new Error(ev.message));
  });
  addEventListener("unhandledrejection", (ev) => {
    const e = ev.reason;
    if (e instanceof ApiFailure) {
      console.warn("[opsdesk] not handled:", e.message);
      if (e.write) tellFailed(e); // a change that was refused must not go unseen
      return;
    }
    if (missingPart(e) && reloadOnce()) return;
    reportProblem("promise", e);
  });
}

/** Read the page again after a change that worked. A re-read that fails must not make the change look
 * refused: it only adds a short note to what the change said. */
export async function refreshAfter(...steps: (() => unknown)[]): Promise<string> {
  try {
    await Promise.all(steps.map((step) => step()));
    return "";
  } catch (e) {
    console.warn("[opsdesk] re-read after a change failed:", failText(e));
    return " The page could not be refreshed: reload it to see the change.";
  }
}
