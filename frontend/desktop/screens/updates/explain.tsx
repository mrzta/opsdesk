// "What could break?" and "Explain this": the server gathers the facts, the answer is shown here.
import { useEffect, useRef, useState } from "preact/hooks";
import { usePoll } from "../../../src/poll";
import { call, read } from "../../../src/api";
import { openPage } from "../../nav";
import { errText } from "../../pieces";

type Turn = { running?: boolean; step?: string; answer?: string; error?: string };
type Chat = { id: string; turns: Turn[] };

export function Explain({ kind, subject, label, area }: { kind: string; subject: string; label: string; area: string }) {
  const [on, setOn] = useState(false);
  const [chat, setChat] = useState<Chat | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const now = useRef(subject);
  now.current = subject;
  const load = () =>
    read<{ chat: Chat | null }>("explain.view", { kind, ref: subject }).then(
      (r) => void (now.current === subject && setChat(r.chat)),
      (e) => setError(errText(e)),
    );
  const turn = chat?.turns.at(-1);
  useEffect(() => {
    setChat(null);
    setError("");
    read<{ areas: string[] }>("ai.ready").then((r) => {
      setOn(r.areas.includes(area));
      if (r.areas.includes(area)) void load();
    }, () => {});
  }, [kind, subject]);
  usePoll(load, !!turn?.running, 2500);
  if (!on) return null;
  async function start() {
    setBusy(true);
    setError("");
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
    <div class="up-explain">
      <div class="up-acts">
        {!turn?.running && (
          <button type="button" class="dk-btn up-sm" disabled={busy} onClick={() => void start()}>{busy ? "Starting…" : turn ? "Look again" : label}</button>
        )}
        {turn?.answer && <button type="button" class="dk-link" onClick={() => openPage(`/ask/${chat!.id}`)}>Ask more about this</button>}
      </div>
      {turn?.running && <p class="dk-muted" role="status">{turn.step || "Working…"}</p>}
      {turn?.answer && <p class="up-answer">{turn.answer}</p>}
      {(error || turn?.error) && <p class="dk-err" role="alert">{error || turn?.error}</p>}
    </div>
  );
}
