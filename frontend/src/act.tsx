// One action at a time: busy while it runs, then the server's error or a short note next to it.
import { useState } from "preact/hooks";
import { copyText, failText } from "./crash";

export function useAct(after?: () => unknown) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  async function run<T>(fn: () => Promise<T>, done?: (r: T) => string): Promise<T | undefined> {
    setBusy(true);
    setError("");
    setNote("");
    try {
      const r = await fn();
      setNote(done ? done(r) : "Saved.");
      await after?.(); // the page shows what the server says now, not what we expect
      return r;
    } catch (e) {
      setError(failText(e));
      return undefined;
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, note, run, clear: () => (setError(""), setNote("")) };
}
export type Act = ReturnType<typeof useAct>;

export function Said({ act }: { act: Act }) {
  return (
    <>
      {act.error && <p class="error" role="alert">{act.error}</p>}
      {act.note && !act.error && <p class="ok" role="status">{act.note}</p>}
    </>
  );
}

export function CopyButton({ text, label, primary }: { text: string; label: string; primary?: boolean }) {
  const [said, setSaid] = useState("");
  const copy = async () => {
    setSaid((await copyText(text)) ? "Copied" : "Select it and copy by hand");
    setTimeout(() => setSaid(""), 2000);
  };
  return <button type="button" class={primary ? "btn" : "btn secondary"} onClick={() => void copy()}>{said || label}</button>;
}

/** An on/off switch with its own name for screen readers. */
export function Switch({ on, label, busy, onChange }: { on: boolean; label: string; busy?: boolean; onChange: (on: boolean) => void }) {
  return (
    <button type="button" role="switch" class="switch" aria-checked={on} aria-label={label} title={label} disabled={busy} onClick={() => onChange(!on)}>
      <span />
    </button>
  );
}
