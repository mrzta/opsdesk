// Small shared pieces for the Security screen: loaders, row keys, menus and status text.
import type { ComponentChildren } from "preact";
import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { loadSettings } from "../../../src/settings-store";
import { useDismiss } from "../../../src/dismiss";
import { errText, toneClass } from "../../pieces";
import { refreshAfter, copyText } from "../../../src/crash";

export function useLoader<T>(load: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const seq = useRef(0);
  const key = JSON.stringify(deps);
  async function reload() {
    const n = ++seq.current;
    setLoading(true);
    try {
      const r = await load();
      if (n !== seq.current) return;
      setData(r);
      setError("");
    } catch (e) {
      if (n === seq.current) setError(errText(e));
    } finally {
      if (n === seq.current) setLoading(false);
    }
  }
  useEffect(() => {
    void reload();
  }, [key]);
  return { data, error, loading, reload, setData };
}

export function usePartRun(reload?: () => Promise<void> | void, refreshSummary = true) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  async function run<T>(fn: () => Promise<T>, done?: (r: T) => string): Promise<T | undefined> {
    setBusy(true);
    setError("");
    setNote("");
    try {
      const r = await fn();
      const stale = await refreshAfter(() => reload?.(), () => refreshSummary && loadSettings());
      setNote((done ? done(r) : "Saved.") + stale);
      return r;
    } catch (e) {
      setError(errText(e));
      return undefined;
    } finally {
      setBusy(false);
    }
  }
  return {
    busy,
    error,
    note,
    run,
    clear: () => {
      setError("");
      setNote("");
    },
  };
}

export type PartRun = ReturnType<typeof usePartRun>;

export function StateTag({ tone, children }: { tone: string; children: ComponentChildren }) {
  return <span class={`se-tag ${toneClass(tone as never)}`}>{children}</span>;
}

export function stamp(ts: number): string {
  return ts ? new Date(ts * 1000).toLocaleString() : "";
}

export function CopyButton({ text, label, primary }: { text: string; label: string; primary?: boolean }) {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(false), 1500);
    return () => clearTimeout(timer);
  }, [copied]);
  return (
    <button
      type="button"
      class={`dk-btn${primary ? " primary" : ""}`}
      onClick={() =>
        copyText(text).then(
          (ok) => ok && setCopied(true),
        )
      }
    >
      {copied ? "Copied" : label}
    </button>
  );
}

export type MenuItem = { label: string; run: () => void; danger?: boolean; off?: boolean };
export type MenuAt = { x: number; y: number; title?: string; items: MenuItem[] };

function RowMenu({ at, onClose }: { at: MenuAt; onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useDismiss(ref, true, onClose);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const w = el.offsetWidth;
    const h = el.offsetHeight;
    el.style.left = `${Math.max(8, Math.min(at.x, innerWidth - w - 8))}px`;
    el.style.top = `${Math.max(8, Math.min(at.y, innerHeight - h - 8))}px`;
  }, [at]);
  useEffect(() => {
    addEventListener("resize", onClose);
    return () => removeEventListener("resize", onClose);
  }, [onClose]);
  return (
    <div
      class="se-menu"
      role="menu"
      aria-label={at.title ?? "Actions"}
      tabIndex={-1}
      ref={ref}
      onContextMenu={(e) => e.preventDefault()}
    >
      {at.title && <strong class="se-menutitle">{at.title}</strong>}
      {at.items.map((m, i) => (
        <button
          key={`${m.label}-${i}`}
          type="button"
          role="menuitem"
          class={`se-menuitem${m.danger ? " se-danger" : ""}`}
          disabled={m.off}
          onClick={() => {
            onClose();
            m.run();
          }}
        >
          {m.label}
        </button>
      ))}
    </div>
  );
}

export function useMenu() {
  const [at, setAt] = useState<MenuAt | null>(null);
  const open = (e: MouseEvent, items: MenuItem[], title?: string) => {
    e.preventDefault();
    e.stopPropagation();
    setAt({ x: e.clientX, y: e.clientY, title, items });
  };
  const node = at ? <RowMenu at={at} onClose={() => setAt(null)} /> : null;
  return { open, node };
}

export function rowKeys(e: KeyboardEvent, actions: { open?: () => void; remove?: () => void } = {}) {
  const row = e.currentTarget as HTMLElement;
  if (e.key === "ArrowDown" || e.key === "ArrowUp" || e.key === "Home" || e.key === "End") {
    const list = row.closest("[data-se-rows]");
    if (!list) return;
    const rows = Array.from(list.querySelectorAll<HTMLElement>("[data-se-row]"));
    const i = rows.indexOf(row);
    if (i < 0 || !rows.length) return;
    const next =
      e.key === "Home"
        ? 0
        : e.key === "End"
          ? rows.length - 1
          : e.key === "ArrowDown"
            ? Math.min(rows.length - 1, i + 1)
            : Math.max(0, i - 1);
    e.preventDefault();
    rows[next]?.focus();
    return;
  }
  if (e.target !== e.currentTarget) return;
  if (e.key === "Enter" && actions.open) {
    e.preventDefault();
    actions.open();
  } else if ((e.key === "Delete" || e.key === "Backspace") && actions.remove) {
    e.preventDefault();
    actions.remove();
  }
}

export function Loading() {
  return <p class="dk-muted" role="status">Loading…</p>;
}

export function ErrorLine({ text, retry }: { text: string; retry?: () => void }) {
  return (
    <p class="se-errline" role="alert">
      {text}
      {retry && (
        <>
          {" "}
          <button type="button" class="dk-link" onClick={retry}>
            Try again
          </button>
        </>
      )}
    </p>
  );
}
