// Progress for the whole app, in three steps so quick actions stay calm: the button that was pressed
// spins after a moment, a thin bar runs under the header, and anything that takes several seconds gets
// a line in the tray (with a real percentage where there is one) that stays while you change pages.
import { Check, ChevronDown, ChevronUp, CircleAlert, X } from "lucide-preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { bytes } from "./format";
import { save, saved } from "./storage";

const SHOW_MS = 250; // quicker than this and nothing is shown
const TRAY_MS = 4000; // slower than this and it gets a line in the tray

export type Task = {
  id: number;
  title: string;
  detail: string;
  done: number;
  total: number; // 0: no percentage known
  unit: "bytes" | "items";
  started: number;
  state: "running" | "done" | "failed";
  cancel?: () => void;
  retry?: () => void;
};

/** A copy or move that runs on the server (core/transfers.py). */
export type ServerTransfer = {
  id: string;
  verb: "copy" | "move";
  state: "queued" | "running" | "stopping" | "stopped" | "done" | "failed";
  title: string;
  from: string;
  to: string;
  bytes: number;
  bytes_total: number;
  file: number;
  files: number;
  current: string;
  speed: number;
  left: number;
  error: string;
  detail: string;
  skipped: number;
  links: number;
  created: number;
};
type Acts = { stop: (id: string) => void; retry: (id: string) => void; dismiss: (id: string) => void };

let tasks: Task[] = [];
let transfers: ServerTransfer[] = [];
let acts: Acts | null = null;
let inFlight = 0;
let seq = 0;
const listeners = new Set<() => void>();
const emit = () => listeners.forEach((l) => l());

/** Work worth telling about in Windows when nobody is looking: it ran a while, or on the server. */
export type Finished = { id: string; title: string; failed: boolean };
const LONG_MS = 10_000;
let onFinished: ((f: Finished) => void) | null = null;
export function hearFinished(fn: (f: Finished) => void) {
  onFinished = fn;
}
function ended(id: number, title: string, failed: boolean) {
  const t = tasks.find((x) => x.id === id);
  if (t?.state === "running" && Date.now() - t.started >= LONG_MS) onFinished?.({ id: `task:${t.started}`, title, failed });
}

function patch(id: number, p: Partial<Task>) {
  tasks = tasks.map((t) => (t.id === id ? { ...t, ...p } : t));
  emit();
}
function drop(id: number) {
  tasks = tasks.filter((t) => t.id !== id);
  emit();
}

/** A long action with its own line in the tray. Finished lines leave by themselves; failed ones stay. */
export function startTask(title: string, more: Partial<Task> = {}) {
  const id = ++seq;
  tasks = [...tasks, { id, title, detail: "", done: 0, total: 0, unit: "items", started: Date.now(), state: "running", ...more }];
  emit();
  return {
    update: (p: Partial<Task>) => patch(id, p),
    finish: (text: string) => {
      ended(id, text, false);
      patch(id, { state: "done", title: text, detail: "", cancel: undefined });
      setTimeout(() => drop(id), 5000);
    },
    fail: (text: string, retry?: () => void) => {
      const t = tasks.find((x) => x.id === id);
      if (t) ended(id, t.title, true);
      patch(id, { state: "failed", detail: text, cancel: undefined, retry: retry && (() => (drop(id), retry())) });
    },
    remove: () => drop(id),
  };
}

export function setTransfers(list: ServerTransfer[], a: Acts) {
  for (const t of list) {
    const before = transfers.find((x) => x.id === t.id)?.state;
    if (before && before !== t.state && (t.state === "done" || t.state === "failed")) onFinished?.({ id: `transfer:${t.id}`, title: t.title, failed: t.state === "failed" });
  }
  transfers = list;
  acts = a;
  emit();
}

export const uploading = () => tasks.some((t) => t.state === "running" && t.unit === "bytes");

// The control behind a request: whatever was pressed just before it was sent.
let pressed: { el: HTMLElement; label: string; at: number } | null = null;
document.addEventListener(
  "click",
  (e) => {
    const el = (e.target as Element | null)?.closest?.<HTMLElement>("button, summary, [role=switch]");
    if (el) pressed = { el, label: (el.getAttribute("aria-label") || el.textContent || "").trim().replace(/…$/, ""), at: Date.now() };
  },
  true,
);

const toldNodes = new WeakMap<HTMLElement, string>();
/** The page writes an action's outcome near its top. When that is out of sight, say it in the tray. */
function tell() {
  for (const el of document.querySelectorAll<HTMLElement>(".error[role=alert], .ok-note[role=status]")) {
    const text = (el.textContent ?? "").trim();
    const r = el.getBoundingClientRect();
    if (!text || toldNodes.get(el) === text || !r.width || (r.bottom > 60 && r.top < innerHeight - 70)) continue;
    toldNodes.set(el, text);
    if (el.classList.contains("error")) startTask("That did not work").fail(text);
    else startTask(text).finish(text);
  }
}

/** Follow one request until the returned function is called. */
export function track(quiet = false): () => void {
  if (quiet) return () => {};
  const from = pressed && Date.now() - pressed.at < 1000 ? pressed : null;
  let shown = false;
  let tray: ReturnType<typeof startTask> | null = null;
  const t1 = setTimeout(() => {
    shown = true;
    inFlight += 1;
    from?.el.setAttribute("data-wait", "");
    emit();
  }, SHOW_MS);
  const t2 = setTimeout(() => {
    if (from) tray = startTask(from.label.slice(0, 60) || "Working", { detail: "Waiting for the server" });
  }, TRAY_MS);
  return () => {
    clearTimeout(t1);
    clearTimeout(t2);
    tray?.remove();
    if (from) setTimeout(tell, 120);
    if (!shown) return;
    inFlight -= 1;
    from?.el.removeAttribute("data-wait");
    emit();
  };
}

function useProgress() {
  const [, tick] = useState(0);
  useEffect(() => {
    const on = () => tick((n) => n + 1);
    listeners.add(on);
    return () => void listeners.delete(on);
  }, []);
}

/** Set a bar's width through the DOM: the page's policy allows no inline styles. */
export function Bar({ share, label }: { share: number | null; label: string }) {
  const fill = useRef<HTMLSpanElement>(null);
  useEffect(() => {
    if (fill.current) fill.current.style.width = share == null ? "" : `${Math.round(share * 100)}%`;
  }, [share]);
  return (
    <span class={`pbar${share == null ? " any" : ""}`} role="progressbar" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={share == null ? undefined : Math.round(share * 100)}>
      <span ref={fill} />
    </span>
  );
}

function elapsed(ms: number) {
  const s = Math.max(0, Math.round(ms / 1000));
  return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`;
}

function Line({ t }: { t: Task }) {
  const took = Date.now() - t.started;
  const share = t.total > 0 && !(t.unit === "items" && t.total === 1) ? Math.min(1, t.done / t.total) : null;
  // A time left is only said once there is enough behind it to go by.
  const left = share && t.unit === "bytes" && took > 3000 && share < 1 ? (took / share) * (1 - share) : 0;
  const amount = share == null ? "" : t.unit === "bytes" ? `${bytes(t.done)} of ${bytes(t.total)}` : `${t.done} of ${t.total}`;
  const speed = t.unit === "bytes" && took > 3000 && t.done ? `${bytes((t.done / took) * 1000)}/s` : "";
  return (
    <li class={t.state}>
      {t.state === "done" && <Check size={18} aria-hidden="true" />}
      {t.state === "failed" && <CircleAlert size={18} aria-hidden="true" />}
      <div>
        <strong>{t.title}</strong>
        {t.state === "running" && <Bar share={share} label={t.title} />}
        <small>
          {t.state === "running"
            ? [t.detail, amount, speed, left ? `about ${elapsed(left)} left` : elapsed(took)].filter(Boolean).join(" · ")
            : t.detail}
        </small>
      </div>
      {t.retry && <button type="button" class="xbtn" onClick={t.retry}>Try again</button>}
      {t.state === "running"
        ? t.cancel && <button type="button" class="xbtn" onClick={t.cancel}>Stop</button>
        : <button type="button" class="xbtn icon" aria-label="Dismiss" onClick={() => drop(t.id)}><X size={16} aria-hidden="true" /></button>}
    </li>
  );
}

const count = (n: number, what: string) => `${n} ${what}${n === 1 ? "" : "s"}`;

function Moving({ t }: { t: ServerTransfer }) {
  const going = live(t);
  const verb = t.verb === "move" ? ["Moving", "Moved", "Move"] : ["Copying", "Copied", "Copy"];
  const title = t.state === "done" ? `${verb[1]} ${t.title}` : t.state === "stopped" ? `${verb[2]} stopped: ${t.title}` : `${verb[0]} ${t.title}`;
  const share = t.bytes_total > 0 ? Math.min(1, t.bytes / t.bytes_total) : t.state === "running" ? null : 0;
  const said =
    t.state === "failed" || t.state === "stopped"
      ? [t.error, t.bytes ? `${bytes(t.bytes)} of ${bytes(t.bytes_total)} done` : ""]
      : t.state === "done"
        ? [bytes(t.bytes_total), t.skipped ? `${count(t.skipped, "file")} skipped` : "", t.links ? `${count(t.links, "link")} left out` : ""]
        : t.state === "queued"
          ? [t.detail || "Waiting for another transfer to finish"]
          : t.state === "stopping"
            ? ["Stopping"]
            : [
                t.detail,
                t.files > 1 ? `file ${t.file} of ${t.files}` : "",
                `${bytes(t.bytes)} of ${bytes(t.bytes_total)}`,
                t.speed ? `${bytes(t.speed)}/s` : "",
                t.left ? `about ${elapsed(t.left * 1000)} left` : "",
              ];
  return (
    <li class={t.state === "done" ? "done" : going ? "running" : "failed"}>
      {t.state === "done" && <Check size={18} aria-hidden="true" />}
      {(t.state === "failed" || t.state === "stopped") && <CircleAlert size={18} aria-hidden="true" />}
      <div>
        <strong>{title}</strong>
        <small class="route">{t.from} → {t.to}</small>
        {going && <Bar share={share} label={title} />}
        <small>{said.filter(Boolean).join(" · ")}</small>
      </div>
      {(t.state === "failed" || t.state === "stopped") && <button type="button" class="xbtn" onClick={() => acts?.retry(t.id)}>Try again</button>}
      {going
        ? t.state !== "stopping" && <button type="button" class="xbtn" onClick={() => acts?.stop(t.id)}>Stop</button>
        : <button type="button" class="xbtn icon" aria-label="Dismiss" onClick={() => acts?.dismiss(t.id)}><X size={16} aria-hidden="true" /></button>}
    </li>
  );
}

const live = (t: ServerTransfer) => ["queued", "running", "stopping"].includes(t.state);
const order = (t: ServerTransfer) => (live(t) ? 0 : t.state === "done" ? 2 : 1);
const FOLDED = "opsdesk-tray-folded";

/** The tray's first line: what is going on, and the button that folds the tray to just this line. */
function Summary({ folded, fold }: { folded: boolean; fold: () => void }) {
  const moving = transfers.filter(live);
  const going = tasks.filter((t) => t.state === "running");
  const failed = transfers.filter((t) => t.state === "failed" || t.state === "stopped").length + tasks.filter((t) => t.state === "failed").length;
  const finished = transfers.filter((t) => t.state === "done");
  let done = 0;
  let total = 0;
  for (const t of moving) (done += t.bytes), (total += t.bytes_total);
  for (const t of going) if (t.unit === "bytes" && t.total) (done += t.done), (total += t.total);
  const n = moving.length + going.length;
  const text = [
    n ? `${n} in progress` : "",
    total ? `${bytes(done)} of ${bytes(total)}` : "",
    failed ? `${failed} stopped` : "",
    !n && finished.length ? `${finished.length} finished` : "",
  ].filter(Boolean).join(" · ");
  return (
    <li class="sum">
      <div>
        <strong>{text || "Nothing in progress"}</strong>
        {folded && n > 0 && <Bar share={total ? done / total : null} label="All transfers" />}
      </div>
      {!folded && finished.length > 1 && (
        <button type="button" class="xbtn" onClick={() => finished.forEach((t) => acts?.dismiss(t.id))}>Clear finished</button>
      )}
      <button type="button" class="xbtn icon" aria-expanded={!folded} aria-label={folded ? "Show transfers" : "Fold to one line"} onClick={fold}>
        {folded ? <ChevronUp size={16} aria-hidden="true" /> : <ChevronDown size={16} aria-hidden="true" />}
      </button>
    </li>
  );
}

export function ProgressTray() {
  useProgress();
  const [, tick] = useState(0);
  const [folded, setFolded] = useState(() => saved(FOLDED) === "1");
  const fold = () => {
    save(FOLDED, folded ? "" : "1");
    setFolded(!folded);
  };
  const running = tasks.some((t) => t.state === "running");
  useEffect(() => {
    if (!running) return;
    const i = setInterval(() => tick((n) => n + 1), 1000);
    return () => clearInterval(i);
  }, [running]);
  useEffect(() => {
    const warn = (e: BeforeUnloadEvent) => uploading() && e.preventDefault();
    addEventListener("beforeunload", warn);
    return () => removeEventListener("beforeunload", warn);
  }, []);
  // What finished is in Activity; the tray goes by itself once it was on screen. A failure stays until it is read.
  const idle = tasks.length === 0 && transfers.length > 0 && transfers.every((t) => t.state === "done");
  useEffect(() => {
    if (!idle) return;
    let shown = 0;
    const i = setInterval(() => {
      if (document.hidden || (shown += 1) < 12) return;
      clearInterval(i);
      transfers.forEach((t) => acts?.dismiss(t.id));
    }, 1000);
    return () => clearInterval(i);
  }, [idle]);
  return (
    <>
      {inFlight > 0 && <div class="topline" aria-hidden="true" />}
      {tasks.length + transfers.length > 0 && (
        <ul class={`tray${folded ? " folded" : ""}`} aria-label="In progress">
          {(transfers.length > 0 || tasks.length > 1) && <Summary folded={folded} fold={fold} />}
          {!folded && [...transfers].sort((a, b) => order(a) - order(b)).map((t) => <Moving key={t.id} t={t} />)}
          {!folded && tasks.map((t) => <Line key={t.id} t={t} />)}
        </ul>
      )}
    </>
  );
}
