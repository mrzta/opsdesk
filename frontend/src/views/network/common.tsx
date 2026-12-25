// Shared pieces of the Network parts: one state pill, one way to run an action, one way to confirm.
import { Explain } from "../ask/explain";
import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { call } from "../../api";
import { loadNetwork, loadServices } from "../../store";
import type { State } from "../../types";
import { failText, refreshAfter } from "../../crash";

export function errMessage(e: unknown): string {
  return failText(e);
}

export function Pill({ state, title }: { state: State; title?: string }) {
  return (
    <span class={`pill tone-${state.tone}`} title={title ?? state.detail}>
      {state.label}
    </span>
  );
}

/** One action at a time: busy while it runs, the server's error or a short message next to it. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  async function run<T>(fn: () => Promise<T>, done?: (r: T) => string): Promise<T | undefined> {
    setBusy(true);
    setError("");
    setNote("");
    try {
      const r = await fn();
      // The page shows what the server says now, not what we expect: re-read the record.
      const stale = await refreshAfter(loadNetwork, loadServices);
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

export function Status({ error, note }: { error: string; note: string }) {
  return (
    <>
      {error && <p class="error" role="alert">{error}</p>}
      {error.length > 30 && <Explain kind="error" subject={error.slice(0, 600)} label="What does this mean?" key={error} />}
      {note && <p class="ok-note" role="status">{note}</p>}
    </>
  );
}

/** Call one operation through /api/v1. */
export function op<T>(id: string, input: Record<string, unknown> = {}, quiet = false) {
  return call<T>(id, input, quiet);
}

/** A button that asks first, in the page, and says what will happen. */
export function Confirm(props: {
  label: string;
  title: string;
  confirmLabel: string;
  onConfirm: () => boolean | void | Promise<boolean | void>;
  busy?: boolean;
  secondary?: boolean;
  children?: ComponentChildren;
}) {
  const [open, setOpen] = useState(false);
  const yes = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (open) yes.current?.focus();
  }, [open]);
  if (!open) {
    return (
      <button type="button" class={props.secondary ? "btn secondary" : "btn"} disabled={props.busy} onClick={() => setOpen(true)}>
        {props.label}
      </button>
    );
  }
  return (
    <div class="confirm" role="group" aria-label={props.title} onKeyDown={(e) => e.key === "Escape" && setOpen(false)}>
      <strong>{props.title}</strong>
      {props.children && <p class="muted">{props.children}</p>}
      <div class="btn-row">
        <button
          type="button"
          class="btn"
          ref={yes}
          disabled={props.busy}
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

// The parts of the VPN server, in the same order as in the app. The tabs (vpn-head.tsx) and the menu are made from this.
export const PARTS = [
  ["", "Connected"],
  ["vpn/exits", "Exits"],
  ["vpn/lan", "LAN"],
  ["dns", "DNS"],
  ["domains", "Domains"],
  ["domains/online", "Online"],
  ["vpn", "Server"],
] as const;
