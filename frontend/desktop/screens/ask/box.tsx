// The question box: type it, or say it where the browser can listen.
import { Mic, Square } from "lucide-preact";
import { useEffect, useRef, useState } from "preact/hooks";

type Heard = { results: ArrayLike<ArrayLike<{ transcript: string }> & { isFinal: boolean }> };
type Listener = {
  lang: string;
  interimResults: boolean;
  start(): void;
  stop(): void;
  abort?(): void;
  onresult: (e: Heard) => void;
  onerror: (e: { error: string }) => void;
  onend: () => void;
};
const win = window as unknown as Record<string, new () => Listener>;
const Speech = win.SpeechRecognition ?? win.webkitSpeechRecognition;

export function Box({ follow, busy, send }: { follow: boolean; busy: boolean; send: (q: string) => Promise<boolean> }) {
  const [q, setQ] = useState("");
  const [hears, setHears] = useState(false);
  const [error, setError] = useState("");
  const mic = useRef<Listener | null>(null);
  const live = useRef(true);
  useEffect(() => () => {
    live.current = false;
    if (mic.current?.abort) mic.current.abort();
    else mic.current?.stop();
  }, []);

  async function go(text: string) {
    if (text.trim() && (await send(text.trim()))) setQ("");
  }

  function listen() {
    if (mic.current) return mic.current.stop();
    const m = new Speech();
    let said = "";
    m.lang = navigator.language;
    m.interimResults = true;
    m.onresult = (e) => {
      said = Array.from(e.results, (r) => r[0].transcript).join(" ").trim();
      setQ(said);
    };
    m.onerror = (e) => {
      if (e.error !== "no-speech" && e.error !== "aborted") {
        setError(e.error === "not-allowed" ? "The microphone is blocked for this site." : "Listening did not work here. Type it instead.");
      }
    };
    m.onend = () => {
      mic.current = null;
      setHears(false);
      if (live.current) void go(said);
    };
    mic.current = m;
    setError("");
    setHears(true);
    try {
      m.start();
    } catch (e) {
      mic.current = null;
      setHears(false);
      setError(e instanceof Error && /not-allowed/i.test(e.message) ? "The microphone is blocked for this site." : "Listening did not work here. Type it instead.");
    }
  }

  return (
    <form
      class="ak-box"
      onSubmit={(e) => {
        e.preventDefault();
        void go(q);
      }}
    >
      <input
        class="ak-input"
        type="text"
        enterkeyhint="send"
        maxLength={1000}
        aria-label={follow ? "Ask a follow-up" : "Your question"}
        placeholder={hears ? "Listening…" : follow ? "Ask a follow-up" : "Why is storage slow?"}
        value={q}
        onInput={(e) => setQ(e.currentTarget.value)}
      />
      {Speech && (
        <button type="button" class="dk-btn ak-mic" aria-pressed={hears} aria-label={hears ? "Stop listening" : "Say it"} disabled={busy} onClick={listen}>
          {hears ? <Square size={16} aria-hidden="true" /> : <Mic size={18} aria-hidden="true" />}
        </button>
      )}
      <button type="submit" class="dk-btn primary" disabled={busy || !q.trim()}>
        {busy ? "Asking…" : "Ask"}
      </button>
      {error && <p class="ak-err" role="alert">{error}</p>}
    </form>
  );
}
