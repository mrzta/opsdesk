// "Explain" on any page: one button that says what happened to this thing, why, and what to do, right there.
// The page only names the thing (kind and ref); the server gathers the facts (opsdesk/core/explain.py).
import { usePoll } from "../../poll";
import { Sparkles } from "lucide-preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { call, read } from "../../api";
import { ago } from "../../format";
import { onStream } from "../../store";
import type { BgJob } from "../../types";
import { TurnView } from "./ask";
import type { Turn } from "./bits";
import { failText } from "../../crash";

type Ready = { areas: string[]; provider: string };
type Chat = { id: string; turns: Turn[] };
let known: Ready | null = null;
let asked: Promise<void> | null = null;
const waiting = new Set<() => void>();

/** Asked once for the whole app; `refreshAi` after the settings change. */
export function refreshAi() {
  asked = read<Ready>("ai.ready").then((r) => void (known = r), () => { asked = null; }).then(() => waiting.forEach((f) => f()));
}
/** May this part of the app use AI now? False until known, so a page never flashes a button that goes away. */
export function useAi(area: string): boolean {
  const [, draw] = useState(0);
  useEffect(() => {
    const f = () => draw((n) => n + 1);
    waiting.add(f);
    if (!asked) refreshAi();
    return () => void waiting.delete(f);
  }, []);
  return !!known?.areas.includes(area);
}

export function Explain({ kind, subject, label = "Explain", area = "explain", saved = false }: {
  kind: string; subject: string; label?: string; area?: string;
  saved?: boolean; // look for an earlier answer when the page opens
}) {
  const on = useAi(area);
  const [chat, setChat] = useState<Chat | null>(null);
  const [step, setStep] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const now = useRef(subject);
  now.current = subject;
  const load = () =>
    read<{ chat: Chat | null }>("explain.view", { kind, ref: subject }).then((r) => void (now.current === subject && setChat(r.chat)), (e: Error) => setError(e.message));
  const turn = chat?.turns.at(-1);
  useEffect(() => {
    setChat(null);
    setError("");
    if (saved && on) void load();
  }, [kind, subject, on]);
  useEffect(() => {
    if (!turn?.running) return;
    const off = onStream("job", (raw) => {
      const j = raw as BgJob;
      if (j.kind !== `ask:${turn.id}`) return;
      if (j.state === "running") setStep(j.detail);
      else void load();
    });
    return off;
  }, [turn?.id, turn?.running]);
  usePoll(load, !!turn?.running, 2500, false); // for a phone that slept through the stream
  if (!on) return null;
  async function start() {
    setBusy(true);
    setError("");
    setStep("");
    try {
      await call("explain.start", { kind, ref: subject }, true);
      await load();
    } catch (e) {
      setError(failText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div class="explain">
      {turn && <TurnView chat={chat!.id} t={turn} step={step || turn.step} reload={load} />}
      <div class="btn-row">
        {!turn?.running && (
          <button type="button" class="btn secondary" disabled={busy} onClick={() => void start()}>
            <Sparkles size={16} aria-hidden="true" /> {busy ? "Starting…" : turn ? "Look again" : label}
          </button>
        )}
        {turn?.answer && <a class="btn-link" href={`/app/ask/${chat!.id}`}>Ask more about this</a>}
        {turn && !turn.running && <span class="s">{ago(turn.at)}</span>}
      </div>
      {error && <p class="s" role="status">{error}</p>}
    </div>
  );
}
