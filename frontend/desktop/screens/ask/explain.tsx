// "What does this mean?": the server gathers the facts around an error and answers here.
import { useEffect, useRef, useState } from "preact/hooks";
import { usePoll } from "../../../src/poll";
import { call, read } from "../../../src/api";
import { errText } from "../../pieces";
import { openPage } from "../../nav";
import { Prose } from "./prose";

type Turn = { running?: boolean; step?: string; answer?: string; error?: string };
type Chat = { id: string; turns: Turn[] };

/** An error as the page shows it, with the AI's explanation when it is worth asking for. */
export function Problem({ text }: { text: string }) {
  if (!text) return null;
  return (
    <>
      <p class="ak-err" role="alert">{text}</p>
      {text.length > 30 && <ExplainError text={text} />}
    </>
  );
}

function ExplainError({ text }: { text: string }) {
  const subject = text.slice(0, 600);
  const [on, setOn] = useState(false);
  const [chat, setChat] = useState<Chat | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const now = useRef(subject);
  now.current = subject;
  const load = () =>
    read<{ chat: Chat | null }>("explain.view", { kind: "error", ref: subject }).then(
      (r) => void (now.current === subject && setChat(r.chat)),
      (e) => setError(errText(e)),
    );
  useEffect(() => {
    setChat(null);
    setError("");
    read<{ areas: string[] }>("ai.ready").then((r) => setOn(r.areas.includes("explain")), () => {});
  }, [subject]);
  const turn = chat?.turns.at(-1);
  usePoll(load, !!turn?.running, 2500);
  if (!on) return null;
  async function start() {
    setBusy(true);
    setError("");
    try {
      await call("explain.start", { kind: "error", ref: subject }, true);
      await load();
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div class="ak-explain">
      {turn?.running && <p class="ak-muted" role="status">{turn.step || "Looking…"}</p>}
      {turn?.answer && <Prose text={turn.answer} />}
      {!turn?.running && (
        <div class="ak-row">
          <button type="button" class="dk-link" disabled={busy} onClick={() => void start()}>
            {busy ? "Starting…" : turn ? "Look again" : "What does this mean?"}
          </button>
          {turn?.answer && chat && (
            <button type="button" class="dk-link" onClick={() => openPage(`/ask/${chat.id}`)}>Ask more about this</button>
          )}
        </div>
      )}
      {(error || turn?.error) && <p class="ak-err" role="alert">{error || turn?.error}</p>}
    </div>
  );
}
