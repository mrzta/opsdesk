// Shared pieces of the Settings parts. Reuses the Network part's pill, confirm and status.
import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { loadJobs, loadSettings } from "../../settings-store";
import { errMessage } from "../network/common";
import { refreshAfter } from "../../crash";

export { Confirm, Pill, Status, errMessage, op } from "../network/common";

export function stamp(ts: number): string {
  return ts ? new Date(ts * 1000).toLocaleString() : "";
}

export function Crumb({ here }: { here: string }) {
  return (
    <p class="crumbs">
      <a href="/app/settings">Settings</a> / {here}
    </p>
  );
}

export function Trail({ here, parent }: { here: string; parent: { href: string; label: string }[] }) {
  return (
    <p class="crumbs">
      {parent.map((p) => (
        <>
          <a href={p.href}>{p.label}</a> /{" "}
        </>
      ))}
      {here}
    </p>
  );
}

/** Read one part from /api/v1, and reload it after any write. */
export function useLoader<T>(load: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState("");
  const key = JSON.stringify(deps);
  async function fetchNow() {
    try {
      const r = await load();
      setData(r);
      setError("");
      return r;
    } catch (e) {
      setError(errMessage(e));
      return null;
    }
  }
  useEffect(() => {
    void fetchNow();
  }, [key]);
  async function reload() {
    try {
      const r = await load();
      setData(r);
      setError("");
    } catch (e) {
      setError(errMessage(e));
    }
  }
  return { data, error, reload };
}

/** One action at a time; afterwards the server's records are re-read (never optimistic). */
export function useSettingsAction(reload?: () => void) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  async function run<T>(fn: () => Promise<T>, done?: (r: T) => string): Promise<T | undefined> {
    setBusy(true);
    setError("");
    setNote("");
    try {
      const r = await fn();
      const stale = await refreshAfter(async () => (await Promise.all([loadSettings(), loadJobs()]), reload?.()));
      setNote((done ? done(r) : "Saved.") + stale);
      return r;
    } catch (e) {
      setError(errMessage(e));
      return undefined;
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, note, run, clear: () => (setError(""), setNote("")) };
}

/** One write at a time: busy while it runs, the server's error or a short note next to it. */
export function usePartAction(reload?: () => Promise<void> | void, refreshSummary = true) {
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
      setError(errMessage(e));
      return undefined;
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, note, run, clear: () => (setError(""), setNote("")) };
}

export function Crumbs({ here }: { here: string }) {
  return (
    <p class="crumbs">
      <a href="/app/settings">Settings</a> / {here}
    </p>
  );
}

/** A button that asks first, in the page, with room for a password or typed confirmation. */
export function Ask(props: {
  label: string;
  title: string;
  confirmLabel: string;
  onConfirm: () => boolean | void | Promise<boolean | void>;
  busy?: boolean;
  disabled?: boolean;
  secondary?: boolean;
  children?: ComponentChildren;
}) {
  const [open, setOpen] = useState(false);
  const yes = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (open && !props.disabled) yes.current?.focus();
  }, [open, props.disabled]);
  if (!open) {
    return (
      <button
        type="button"
        class={props.secondary ? "btn secondary" : "btn"}
        disabled={props.busy}
        onClick={() => setOpen(true)}
      >
        {props.label}
      </button>
    );
  }
  return (
    <div
      class="confirm"
      role="group"
      aria-label={props.title}
      onKeyDown={(e) => e.key === "Escape" && setOpen(false)}
    >
      <strong>{props.title}</strong>
      {props.children && <div class="muted">{props.children}</div>}
      <div class="btn-row">
        <button
          type="button"
          class="btn"
          ref={yes}
          disabled={props.busy || props.disabled}
          onClick={async () => {
            let ok = true;
            try {
              const r = await props.onConfirm();
              if (r === false) ok = false;
            } catch {
              ok = false;
            }
            if (ok) setOpen(false);
          }}
        >
          {props.busy ? "Working…" : props.confirmLabel}
        </button>
        <button type="button" class="btn secondary" disabled={props.busy} onClick={() => setOpen(false)}>
          Cancel
        </button>
      </div>
    </div>
  );
}
