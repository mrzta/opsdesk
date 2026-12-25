// The small shared parts of the Proxmox screen: state lights, meters, fields, status lines,
// the action hooks, the first-ask window and the gate that waits for Proxmox's choices.
import type { ComponentChildren } from "preact";
import { useEffect, useState } from "preact/hooks";
import { call, read } from "../../api";
import { navigate } from "../../router";
import { ask } from "../../modal";
import type { Tone } from "../../types";
import { failText } from "../../crash";
import { usePoll } from "../../poll";
import { usePveOptions, type PveOptions } from "./data";

function toneClass(tone: Tone | undefined): "good" | "warn" | "bad" | "idle" {
  if (tone === "ok") return "good";
  if (tone === "warn") return "warn";
  if (tone === "bad") return "bad";
  return "idle";
}

export function State({ tone, children }: { tone: Tone; children: string }) {
  return <span class={`px-state ${toneClass(tone)}`}>{children}</span>;
}

export function Meter({ value, text, tone = "ok" }: { value: number; text: string; tone?: Tone }) {
  const pct = Math.max(0, Math.min(100, value));
  return (
    <span class={`px-meter ${toneClass(tone)}`}>
      <span class="dk-bar" role="img" aria-label={text}>
        <svg viewBox="0 0 100 7" preserveAspectRatio="none" aria-hidden="true">
          <rect class="dk-fill" x="0" y="0" width={pct} height="7" />
        </svg>
      </span>
      <span class="px-metertext">{text}</span>
    </span>
  );
}

export function Field({ label, children, wide = false }: { label: string; children: ComponentChildren; wide?: boolean }) {
  return (
    <label class={`px-field${wide ? " px-wide" : ""}`}>
      <span>{label}</span>
      {children}
    </label>
  );
}

export function Check({ checked, onChange, children }: { checked: boolean; onChange: (on: boolean) => void; children: ComponentChildren }) {
  return (
    <label class="px-check">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.currentTarget.checked)} />
      <span>{children}</span>
    </label>
  );
}

export function Wait({ what, error, retry }: { what: string; error?: string; retry?: () => void }) {
  if (error) {
    return (
      <p class="dk-err" role="alert">
        {what} could not be read: {error}{" "}
        {retry && <button type="button" class="dk-link" onClick={retry}>Try again</button>}
      </p>
    );
  }
  return <p class="dk-muted" role="status">Loading {what}…</p>;
}

export function Nothing({ title, children, action }: { title: string; children?: ComponentChildren; action?: ComponentChildren }) {
  return (
    <div class="px-nothing">
      <strong>{title}</strong>
      {children && <p class="dk-muted">{children}</p>}
      {action && <div class="px-actions">{action}</div>}
    </div>
  );
}

type ExplainTurn = { running?: boolean; step?: string; answer?: string; error?: string };
type Chat = { id: string; turns: ExplainTurn[] };

/** "What does this mean?" under a long error, when AI may be used for that part. */
function Explain({ error }: { error: string }) {
  const [on, setOn] = useState(false);
  const [chat, setChat] = useState<Chat | null>(null);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  const subject = error.slice(0, 600);
  const turn = chat?.turns[chat.turns.length - 1];
  useEffect(() => {
    void read<{ areas: string[] }>("ai.ready").then((r) => setOn(r.areas.includes("explain")), () => undefined);
  }, []);
  const load = () =>
    read<{ chat: Chat | null }>("explain.view", { kind: "error", ref: subject }).then(
      (r) => setChat(r.chat),
      (e) => setFailed(failText(e)),
    );
  usePoll(load, !!turn?.running, 2500, false);
  if (!on) return null;
  async function start() {
    setBusy(true);
    setFailed("");
    try {
      await call("explain.start", { kind: "error", ref: subject }, true);
      await load();
    } catch (e) {
      setFailed(failText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div class="px-explain">
      {turn?.running ? (
        <p class="dk-muted" role="status">{turn.step || "Looking for an answer…"}</p>
      ) : (
        <button type="button" class="dk-link" disabled={busy} onClick={() => void start()}>
          {turn ? "Look again" : "What does this mean?"}
        </button>
      )}
      {turn?.answer && (
        <>
          <p class="px-answer">{turn.answer}</p>
          <button type="button" class="dk-link" onClick={() => navigate(`/ask/${chat!.id}`)}>Ask more about this</button>
        </>
      )}
      {(failed || turn?.error) && <p class="dk-muted" role="status">{failed || turn?.error}</p>}
    </div>
  );
}

export function Status({ error, note }: { error: string; note: string }) {
  if (!error && !note) return null;
  return (
    <>
      {error && <p class="dk-err" role="alert">{error}</p>}
      {error.length > 30 && <Explain key={error} error={error} />}
      {note && <p class="dk-ok" role="status">{note}</p>}
    </>
  );
}

/** A window's action: busy while it runs, the error kept in the window, closed on success. */
export function useSubmit(close: () => void, onDone?: () => void) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function submit(fn: () => Promise<unknown>) {
    setBusy(true);
    setError("");
    try {
      await fn();
      close();
      onDone?.();
    } catch (e) {
      setError(failText(e));
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, submit };
}

export async function sure(title: string, text: string, yes: string, danger = false): Promise<boolean> {
  const ok = await ask<boolean>(title, (close) => (
    <div class="dk-form">
      <p>{text}</p>
      <div class="dk-actions">
        <button type="button" class="dk-btn" onClick={() => close(false)}>Cancel</button>
        <button type="button" class={`dk-btn ${danger ? "danger" : "primary"}`} autoFocus onClick={() => close(true)}>{yes}</button>
      </div>
    </div>
  ));
  return !!ok;
}

/** Wait for Proxmox's choices (bridges, storages, images) once, for every form that needs them. */
export function OptionsGate({ hostId, node, children }: { hostId: string; node: string; children: (o: PveOptions) => ComponentChildren }) {
  const { options, error } = usePveOptions(hostId, node);
  if (error) return <p class="dk-err" role="alert">{error}</p>;
  if (!options) {
    return node ? <p class="dk-muted" role="status">Reading the Proxmox choices…</p> : <p class="dk-muted">Wait for the Proxmox host to answer, then try again.</p>;
  }
  return <>{children(options)}</>;
}
