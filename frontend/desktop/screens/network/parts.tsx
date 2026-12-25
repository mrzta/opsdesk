// Small pieces of the Network screen: running an action, its answer, asking first and the row menu.
import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { usePoll } from "../../../src/poll";
import { call, read } from "../../../src/api";
import { useDismiss } from "../../../src/dismiss";
import { ask } from "../../../src/modal";
import type { Turn } from "../../../src/views/ask/bits";
import { openPage } from "../../nav";
import { errText } from "../../pieces";
import { refreshAfter } from "../../../src/crash";

export type Act = {
  busy: boolean;
  error: string;
  note: string;
  run: <T>(fn: () => Promise<T>, done: (r: T) => string) => Promise<T | undefined>;
  clear: () => void;
};

/** One action at a time; afterwards the screen is read again, so it shows what the server says now. */
export function useAction(reload: () => Promise<unknown>): Act {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  async function run<T>(fn: () => Promise<T>, done: (r: T) => string) {
    setBusy(true);
    setError("");
    setNote("");
    try {
      const r = await fn();
      const stale = await refreshAfter(reload);
      setNote(done(r) + stale);
      return r;
    } catch (e) {
      setError(errText(e));
      return undefined;
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, note, run, clear: () => (setError(""), setNote("")) };
}

export async function sure(title: string, text: string, yes: string): Promise<boolean> {
  const ok = await ask<boolean>(title, (close) => (
    <div class="dk-form">
      <p>{text}</p>
      <div class="dk-actions">
        <button type="button" class="dk-btn" onClick={() => close(false)}>Cancel</button>
        <button type="button" class="dk-btn primary" autoFocus onClick={() => close(true)}>{yes}</button>
      </div>
    </div>
  ));
  return !!ok;
}

type Chat = { id: string; turns: Turn[] };

/** "What does this mean?" under a long error, when AI may be used for that. */
function Explain({ error }: { error: string }) {
  const [on, setOn] = useState(false);
  const [chat, setChat] = useState<Chat | null>(null);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  const subject = error.slice(0, 600);
  const turn = chat?.turns.at(-1);
  useEffect(() => void read<{ areas: string[] }>("ai.ready").then((r) => setOn(r.areas.includes("explain")), () => undefined), []);
  const load = () => read<{ chat: Chat | null }>("explain.view", { kind: "error", ref: subject }).then((r) => setChat(r.chat), (e) => setFailed(errText(e)));
  usePoll(load, !!turn?.running, 2500);
  if (!on) return null;
  async function start() {
    setBusy(true);
    setFailed("");
    try {
      await call("explain.start", { kind: "error", ref: subject }, true);
      await load();
    } catch (e) {
      setFailed(errText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div class="nt-explain">
      {turn?.running ? (
        <p class="dk-muted" role="status">{turn.step || "Looking for the answer…"}</p>
      ) : (
        <button type="button" class="dk-link" disabled={busy} onClick={() => void start()}>{turn ? "Look again" : "What does this mean?"}</button>
      )}
      {turn?.answer && (
        <>
          <p class="nt-answer">{turn.answer}</p>
          <button type="button" class="dk-link" onClick={() => openPage(`/ask/${chat!.id}`)}>Ask more about this</button>
        </>
      )}
      {(failed || turn?.error) && <p class="dk-muted" role="status">{failed || turn?.error}</p>}
    </div>
  );
}

export function Status({ act }: { act: Act }) {
  if (!act.busy && !act.error && !act.note) return null;
  return (
    <div class="nt-status">
      {act.busy && <p class="dk-muted" role="status">Working…</p>}
      {act.note && <p class="dk-ok" role="status">{act.note}</p>}
      {act.error && <p class="dk-err" role="alert">{act.error}</p>}
      {act.error.length > 30 && <Explain key={act.error} error={act.error} />}
      {!act.busy && <button type="button" class="dk-link" onClick={act.clear}>Close</button>}
    </div>
  );
}

export function Failed({ message, retry }: { message: string; retry: () => void }) {
  return (
    <p class="dk-err" role="alert">
      {message} <button type="button" class="dk-link" onClick={retry}>Try again</button>
    </p>
  );
}

export type MenuItem = { label: string; run: () => void; off?: boolean; on?: boolean };
export type MenuAt = { x: number; y: number; title: string; items: MenuItem[] };

/** Where a row's menu opens: at the pointer, or under the row when the keyboard asked for it. */
export function menuPoint(e: MouseEvent): { x: number; y: number } {
  if (e.clientX || e.clientY) return { x: e.clientX, y: e.clientY };
  const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
  return { x: r.left + 24, y: r.bottom };
}

export function Menu({ at, onClose }: { at: MenuAt; onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useDismiss(ref, true, onClose);
  useLayoutEffect(() => {
    const el = ref.current!;
    el.style.left = `${Math.max(8, Math.min(at.x, innerWidth - el.offsetWidth - 8))}px`;
    el.style.top = `${Math.max(8, Math.min(at.y, innerHeight - el.offsetHeight - 8))}px`;
  }, [at]);
  return (
    <div class="nt-menu" role="menu" aria-label={at.title} tabIndex={-1} ref={ref} onContextMenu={(e) => e.preventDefault()}>
      {at.items.map((m) => (
        <button key={m.label} type="button" class="nt-menuitem" role={m.on == null ? "menuitem" : "menuitemradio"} aria-checked={m.on} disabled={m.off} onClick={() => (onClose(), m.run())}>
          <span class="nt-check" aria-hidden="true">{m.on ? "✓" : ""}</span>
          <span class="nt-cut">{m.label}</span>
        </button>
      ))}
    </div>
  );
}

/** Arrows, Home and End in a list whose rows carry data-row. Returns the new index, or null. */
export function moveRow(e: KeyboardEvent, index: number, count: number): number | null {
  const next = e.key === "ArrowDown" ? index + 1 : e.key === "ArrowUp" ? index - 1 : e.key === "Home" ? 0 : e.key === "End" ? count - 1 : null;
  if (next === null) return null;
  e.preventDefault();
  const to = Math.max(0, Math.min(count - 1, next));
  const list = (e.currentTarget as HTMLElement).parentElement;
  list?.querySelectorAll<HTMLElement>("[data-row]")[to]?.focus();
  return to;
}
