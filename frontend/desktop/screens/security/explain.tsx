// Explain one thing with the same operations the shared page uses, shown in the app's own colours.
import { useEffect, useState } from "preact/hooks";
import { usePoll } from "../../../src/poll";
import { call, read } from "../../../src/api";
import { ago } from "../../../src/format";
import { onStream } from "../../../src/store";
import type { BgJob } from "../../../src/types";
import { openPage } from "../../nav";
import { errText } from "../../pieces";

type Ready = { areas: string[]; provider: string };
type Turn = { id: string; at: number; answer: string | null; error: string | null; running: boolean; step: string };
type Chat = { id: string; turns: Turn[] };
let known: Ready | null = null;
let asked: Promise<void> | null = null;
const waiting = new Set<() => void>();

function useAi(area: string): boolean {
  const [, draw] = useState(0);
  useEffect(() => {
    const f = () => draw((n) => n + 1);
    waiting.add(f);
    if (!asked) {
      asked = read<Ready>("ai.ready")
        .then((r) => void (known = r), () => {})
        .then(() => waiting.forEach((fn) => fn()));
    }
    return () => void waiting.delete(f);
  }, []);
  return !!known?.areas.includes(area);
}

export function Explain({ kind, subject, label = "Explain", area = "explain" }: {
  kind: string;
  subject: string;
  label?: string;
  area?: string;
}) {
  const on = useAi(area);
  const [chat, setChat] = useState<Chat | null>(null);
  const [step, setStep] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const turn = chat?.turns.at(-1);

  async function load() {
    try {
      const r = await read<{ chat: Chat | null }>("explain.view", { kind, ref: subject });
      setChat(r.chat);
      setError("");
    } catch (e) {
      setError(errText(e));
    }
  }

  useEffect(() => {
    setChat(null);
    setError("");
    setStep("");
  }, [kind, subject, on]);

  useEffect(() => {
    if (!turn?.running) return;
    const off = onStream("job", (raw) => {
      const j = raw as BgJob;
      if (j.kind !== `ask:${turn.id}`) return;
      if (j.state === "running") setStep(j.detail);
      else void load();
    });
    return () => off();
  }, [turn?.id, turn?.running]);
  usePoll(load, !!turn?.running, 2500);

  if (!on) return null;

  async function start() {
    setBusy(true);
    setError("");
    setStep("");
    try {
      await call("explain.start", { kind, ref: subject }, true);
      await load();
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div class="se-explain">
      {turn && (
        <div class="se-explain-answer">
          {turn.running ? (
            <span class="se-working" role="status">{step || turn.step || "Looking for the answer…"}</span>
          ) : turn.error ? (
            <span class="se-errline" role="alert">{turn.error}</span>
          ) : (
            turn.answer || ""
          )}
        </div>
      )}
      <div class="se-inline">
        {!turn?.running && (
          <button type="button" class="dk-btn" disabled={busy} onClick={() => void start()}>
            {busy ? "Starting…" : turn ? "Look again" : label}
          </button>
        )}
        {turn?.answer && chat && (
          <button type="button" class="dk-link" onClick={() => openPage(`/ask/${chat.id}`)}>
            Ask more about this
          </button>
        )}
        {turn && !turn.running && <span class="se-note">{ago(turn.at)}</span>}
      </div>
      {error && <p class="se-errline" role="alert">{error}</p>}
    </div>
  );
}
