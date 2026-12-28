// Small parts of the Updates screen: one question window, a right-click menu, loading and errors, one read.
import type { ComponentChildren } from "preact";
import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { read } from "../../../src/api";
import { confirmed } from "../../../src/confirm-you";
import { loadCves } from "../../../src/cves-data";
import { useDismiss } from "../../../src/dismiss";
import { ask } from "../../../src/modal";
import { errText } from "../../pieces";

/** errText, and the plain object that "Confirm it is you" throws when it is cancelled. */
export const problem = (e: unknown): string => (e as { error?: { message?: string } } | null)?.error?.message ?? errText(e);

/** The last thing done, shown under the tabs. */
export function say(text: string, bad = false) {
  dispatchEvent(new CustomEvent("up:say", { detail: { text, bad } }));
}

/** An action that needs no question. */
export async function quietly(fn: () => Promise<unknown>, done: string, after?: () => unknown) {
  say("Working…");
  try {
    await fn();
    await after?.();
    say(done);
  } catch (e) {
    say(errText(e), true);
  }
}

export type Values = { typed: string; reason: string; when: string; ticked: boolean };
type Question = {
  title: string;
  lead?: ComponentChildren;
  button: string;
  danger?: boolean;
  typeName?: string;
  reason?: string; // the label of a reason that must be given
  time?: string; // the label of a date and time
  tick?: string; // the label of a box that must be ticked
  run: (v: Values) => Promise<string>;
};

function Form({ q, close }: { q: Question; close: () => void }) {
  const [v, set] = useState<Values>({ typed: "", reason: "", when: "", ticked: false });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const ready =
    !busy &&
    (!q.typeName || v.typed.trim() === q.typeName) &&
    (!q.reason || !!v.reason.trim()) &&
    (!q.time || !!v.when) &&
    (!q.tick || v.ticked);
  async function submit(e: Event) {
    e.preventDefault();
    if (!ready) return;
    setBusy(true);
    setError("");
    try {
      let done = "";
      await confirmed(async () => void (done = await q.run({ ...v, typed: v.typed.trim() })));
      say(done);
      close();
    } catch (err) {
      setError(problem(err));
      setBusy(false);
    }
  }
  return (
    <form class="dk-form up-dlg" onSubmit={(e) => void submit(e)}>
      {q.lead && <p>{q.lead}</p>}
      {q.typeName && (
        <label class="dk-field">
          <span>Type <strong>{q.typeName}</strong> to confirm</span>
          <input value={v.typed} autoComplete="off" autoFocus onInput={(e) => set({ ...v, typed: e.currentTarget.value })} />
        </label>
      )}
      {q.time && (
        <label class="dk-field">
          <span>{q.time}</span>
          <input type="datetime-local" value={v.when} onInput={(e) => set({ ...v, when: e.currentTarget.value })} />
        </label>
      )}
      {q.reason && (
        <label class="dk-field">
          <span>{q.reason}</span>
          <input value={v.reason} maxLength={200} onInput={(e) => set({ ...v, reason: e.currentTarget.value })} />
        </label>
      )}
      {q.tick && (
        <label class="up-check">
          <input type="checkbox" checked={v.ticked} onChange={(e) => set({ ...v, ticked: e.currentTarget.checked })} /> {q.tick}
        </label>
      )}
      {error && <p class="dk-err" role="alert">{error}</p>}
      <div class="dk-actions">
        <button type="submit" class={`dk-btn ${q.danger ? "danger" : "primary"}`} disabled={!ready}>{busy ? "Working…" : q.button}</button>
        <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function question(q: Question) {
  void ask<void>(q.title, (close) => <Form q={q} close={() => close()} />);
}

export type Item = { label: string; run: () => void; href?: string; off?: boolean };
export type MenuAt = { x: number; y: number; items: Item[] };

export function Menu({ at, close }: { at: MenuAt; close: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useDismiss(ref, true, close);
  useLayoutEffect(() => {
    const el = ref.current!;
    el.style.left = `${Math.max(8, Math.min(at.x, innerWidth - el.offsetWidth - 8))}px`;
    el.style.top = `${Math.max(8, Math.min(at.y, innerHeight - el.offsetHeight - 8))}px`;
    el.querySelector<HTMLElement>("button, a")?.focus();
  }, [at]);
  return (
    <div class="up-menu" role="menu" tabIndex={-1} ref={ref} onContextMenu={(e) => e.preventDefault()}>
      {at.items.map((m) => (
        m.href ? (
          <a key={m.label} role="menuitem" class="up-menu-link" href={m.href} target="_blank" rel="noopener noreferrer" onClick={close}>{m.label}</a>
        ) : (
          <button key={m.label} type="button" role="menuitem" disabled={m.off} onClick={() => (close(), m.run())}>{m.label}</button>
        )
      ))}
    </div>
  );
}

/** onContextMenu for a row. The menu key gives no pointer position, so the row's own is used. */
export function menuFor(open: (m: MenuAt) => void, items: () => Item[]) {
  return (e: MouseEvent) => {
    e.preventDefault();
    const box = (e.currentTarget as HTMLElement).getBoundingClientRect();
    open({ x: e.clientX || box.left + 24, y: e.clientY || box.bottom, items: items() });
  };
}

/** One stored read, again after any action and (with `every`) while the window is visible. */
export function useRead<T>(op: string, input: Record<string, unknown> = {}, every = 0) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState("");
  const key = op + JSON.stringify(input);
  const latest = useRef(key);
  latest.current = key;
  const mounted = useRef(true);
  const busy = useRef(""); // what is being read now: the timer does not ask for the same thing twice
  const reload = (timed = false) => {
    if (timed && busy.current === key) return Promise.resolve();
    busy.current = key;
    return (op === "security.cves" ? (loadCves(true) as Promise<T>) : read<T>(op, input as Record<string, string>))
      .then(
        (r) => void (mounted.current && latest.current === key && (setData(r), setError(""))),
        (e) => void (mounted.current && latest.current === key && setError(errText(e))),
      )
      .finally(() => {
        if (busy.current === key) busy.current = "";
      });
  };
  useEffect(() => {
    mounted.current = true;
    void reload();
    const again = () => void (!document.hidden && reload());
    addEventListener("up:changed", again);
    document.addEventListener("visibilitychange", again);
    const t = every ? setInterval(() => void (!document.hidden && reload(true)), every) : 0;
    return () => {
      mounted.current = false;
      removeEventListener("up:changed", again);
      document.removeEventListener("visibilitychange", again);
      clearInterval(t);
    };
  }, [key, every]);
  return { data, error, reload };
}

export function Wait({ error, retry, what }: { error: string; retry: () => unknown; what: string }) {
  return error ? (
    <p class="dk-err" role="alert">
      {what} could not be read: {error} <button type="button" class="dk-link" onClick={() => void retry()}>Try again</button>
    </p>
  ) : (
    <p class="dk-muted" role="status">Loading…</p>
  );
}
