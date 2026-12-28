// Ask OpsDesk: type or say a question; it looks at the servers, their logs and what happened, and answers.
// It changes nothing by itself: a fix, or a change you asked for, is a button under the answer that asks first.
// The audit is beside it.
import { usePoll } from "../../poll";
import { Mic, Trash2 } from "lucide-preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { read } from "../../api";
import { ago } from "../../format";
import { ask } from "../../modal";
import { Bar } from "../../progress";
import { navigate } from "../../router";
import { onStream, useTick } from "../../store";
import type { BgJob } from "../../types";
import { Skeleton } from "../../ui";
import { errMessage, op, Status } from "../network/common";
import { usePartAction } from "../settings/common";
import { Audit } from "./audit";
import { type AskPage, Prose, takeWaiting, type Turn } from "./bits";
import { PageHead } from "../../page-head";
import "./ask.css";

type Heard = { results: ArrayLike<ArrayLike<{ transcript: string }> & { isFinal: boolean }> };
type Listener = {
  lang: string; interimResults: boolean; start(): void; stop(): void; abort?(): void;
  onresult: (e: Heard) => void; onerror: (e: { error: string }) => void; onend: () => void;
};
const win = window as unknown as Record<string, new () => Listener>;
const Speech = win.SpeechRecognition ?? win.webkitSpeechRecognition;

function Box({ follow, busy, send }: { follow: boolean; busy: boolean; send: (q: string) => Promise<boolean> }) {
  const [q, setQ] = useState("");
  const [hears, setHears] = useState(false);
  const [error, setError] = useState("");
  const mic = useRef<Listener | null>(null);
  const unmounting = useRef(false);
  useEffect(() => () => { unmounting.current = true; if (mic.current?.abort) mic.current.abort(); else mic.current?.stop(); }, []);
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
      if (e.error !== "no-speech" && e.error !== "aborted") setError(e.error === "not-allowed" ? "The microphone is blocked for this site." : "Listening did not work here. Type it instead.");
    };
    m.onend = () => {
      mic.current = null;
      setHears(false);
      if (unmounting.current) return;
      void go(said);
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
      class="ask-box"
      onSubmit={(e) => {
        e.preventDefault();
        void go(q);
      }}
    >
      <input type="text" enterkeyhint="send" maxLength={1000} aria-label={follow ? "Ask a follow-up" : "Your question"} placeholder={hears ? "Listening…" : follow ? "Ask a follow-up" : "Why is storage slow?"} value={q} onInput={(e) => setQ(e.currentTarget.value)} />
      {Speech && <button type="button" class={`btn secondary mic${hears ? " on" : ""}`} aria-pressed={hears} aria-label={hears ? "Stop listening" : "Say it"} disabled={busy} onClick={listen}><Mic size={18} aria-hidden="true" /></button>}
      <button type="submit" class="btn" disabled={busy || !q.trim()}>Ask</button>
      {error && <p class="error" role="alert">{error}</p>}
    </form>
  );
}

export function TurnView({ chat, t, step, reload }: { chat: string; t: Turn; step: string; reload: () => Promise<void> }) {
  const act = usePartAction(reload, false);
  async function fix(n: number) {
    const f = t.fixes[n];
    const yes = await ask<boolean>(f.label, (close) => (
      <>
        {(f.lines ?? [f.ask]).map((x) => <p key={x}>{x}</p>)}
        <div class="btn-row"><button type="button" class="btn" onClick={() => close(true)}>{f.label}</button><button type="button" class="btn secondary" onClick={() => close()}>Cancel</button></div>
      </>
    ));
    if (yes) void act.run(() => op<{ message: string }>("ask.fix", { id: chat, turn: t.id, n }));
  }
  return (
    <section class="ask-turn" aria-label={t.question}>
      <h2 class="ask-q">{t.question}</h2>
      {t.running && (
        <div class="pb flow" role="status">
          <p class="s">{step ? `Looking at: ${step}` : "Reading your question"}</p>
          <Bar share={null} label="Looking for the answer" />
          <div class="btn-row"><button type="button" class="btn secondary" disabled={act.busy} onClick={() => void act.run(() => op("ask.stop", { id: chat, turn: t.id }))}>{act.busy ? "Stopping…" : "Stop"}</button></div>
        </div>
      )}
      {t.error && <p class="pad error" role="alert">{t.error}</p>}
      {t.answer && (
        <div class="pb flow ask-a">
          <Prose text={t.answer} />
          {(t.fixes.length > 0 || !!t.pages?.length) && (
            <div class="btn-row">
              {t.fixes.map((f, n) => !f.done && <button type="button" class="btn" key={f.label} disabled={act.busy} onClick={() => void fix(n)}>{act.busy ? "Working…" : f.label}</button>)}
              {t.pages?.map((p) => <a class="btn secondary" key={p.href} href={p.href}>Open {p.label}</a>)}
            </div>
          )}
          {t.fixes.map((f) => f.done && <p class="ok-note" role="status" key={f.label}>{f.done}</p>)}
        </div>
      )}
      <Status error={act.error} note="" />
      {!!t.steps?.length && !t.running && (
        <p class="pad s ask-foot">Looked at: {t.steps.join(" · ")}. {t.secs ? `${t.secs} s` : ""}{t.tokens ? `, ${t.tokens.toLocaleString()} tokens` : ""}</p>
      )}
    </section>
  );
}

export function AskView({ id }: { id: string }) {
  const [d, setD] = useState<AskPage | null>(null);
  const [error, setError] = useState("");
  const [steps, setSteps] = useState<Record<string, string>>({});
  const act = usePartAction(undefined, false);
  const end = useRef<HTMLElement>(null);
  useTick(60);
  const at = useRef(id);
  at.current = id;
  const load = async (chat = at.current) => {
    try {
      const r = await read<AskPage>("ask.view", { id: chat });
      if (chat === at.current) {
        setD(r);
        setError("");
      }
    } catch (e) {
      if (chat === at.current) setError(errMessage(e));
    }
  };
  async function send(question: string) {
    const r = await act.run(() => op<{ id: string }>("ask.start", { question, id: at.current }));
    if (!r) return false;
    if (r.id !== at.current) navigate(`/ask/${r.id}`);
    else await load();
    requestAnimationFrame(() => end.current?.scrollIntoView({ block: "nearest" }));
    return true;
  }
  useEffect(() => {
    if (d?.chat?.id !== id) void load(id);
  }, [id]);
  useEffect(() => {
    const take = () => {
      const q = takeWaiting();
      if (!q) return;
      at.current = "";
      void send(q);
    };
    take();
    addEventListener("opsdesk-ask", take);
    const off = onStream("job", (raw) => {
      const j = raw as BgJob;
      if (!j.kind?.startsWith("ask:")) return;
      if (j.state === "running") setSteps((s) => ({ ...s, [j.kind.slice(4)]: j.detail }));
      else void load();
    });
    return () => {
      removeEventListener("opsdesk-ask", take);
      off();
    };
  }, []);
  const chat = id && d?.chat?.id === id ? d.chat : null;
  const running = !!chat?.turns.some((t) => t.running);
  // The stream says when an answer is there; this is for a phone that slept through it.
  usePoll(load, running, 2500, false);
  return (
    <div class="board ask-page">
      <PageHead
        title="Activity"
        status={!d && !error ? "Loading Ask" : error ? "Ask is not available" : d?.ready ? "Ready to answer" : "Ask needs to be set up"}
        tone={error ? "bad" : undefined}
        actions={chat ? <button type="button" class="bt end" onClick={() => navigate("/ask")}>New question</button> : undefined}
        tabs={[
          { label: "Timeline", href: "/app/activity", on: false },
          { label: "Logs", href: "/app/activity/logs", on: false },
          { label: "Ask and audits", href: "/app/ask", on: true },
        ]}
      />
      {error && <p class="error" role="alert">{error}</p>}
      {!d && !error && <Skeleton rows={5} label="Opening Ask" />}
      {d && (
        <div class="grid12">
          <div class="w8 col">
            {!d.ready ? (
              <section class="pn" aria-label="Not set up"><div class="pb pt flow"><p>{d.why_not}</p><div class="btn-row"><a class="btn" href="/app/settings/integrations/ai">Connect one</a></div></div></section>
            ) : (
              <>
                {id && !chat && <section class="pn"><p class="pad pt">That question is no longer there. Ask it again.</p></section>}
                {chat?.turns.map((t) => <TurnView chat={chat.id} t={t} step={steps[t.id] || t.step} reload={load} key={t.id} />)}
                <section class="pn" ref={end} aria-label={chat ? "Follow-up" : "Question"}>
                  <div class="pb pt flow">
                    <Box follow={!!chat} busy={act.busy || running} send={send} key={id} />
                    <Status error={act.error} note="" />
                    {!chat && <div class="ask-samples">{d.samples.map((s) => <button type="button" class="btn secondary" key={s} disabled={act.busy} onClick={() => void send(s)}>{s}</button>)}</div>}
                    <p class="s">It looks things up, and changes nothing until you confirm it. The readings, names and log lines it needs go to {d.provider}; passwords, keys and visitors' addresses are taken out first.</p>
                  </div>
                </section>
              </>
            )}
            {d.chats.length > (chat ? 1 : 0) && (
              <section class="pn" aria-label="Earlier questions">
                <div class="pn-h"><h2>Earlier questions</h2></div>
                <ul class="rows">
                  {d.chats.filter((c) => c.id !== id).slice(0, 8).map((c) => (
                    <li key={c.id}>
                      <a class="row-link" href={`/app/ask/${c.id}`}><span class="two"><strong>{c.title}</strong><small>{ago(c.at)}</small></span></a>
                      <button type="button" class="btn secondary mic" disabled={act.busy} aria-label={`Delete “${c.title}”`} onClick={async () => {
                        const yes = await ask<boolean>("Delete this question?", (close) => (
                          <div>
                            <p>{c.title}</p>
                            <p>Its answer goes too. This can not be undone.</p>
                            <div class="btn-row">
                              <button type="button" class="btn danger" onClick={() => close(true)}>Delete</button>
                              <button type="button" class="btn secondary" onClick={() => close()}>Cancel</button>
                            </div>
                          </div>
                        ));
                        if (!yes) return;
                        await act.run(async () => { await op("ask.remove", { id: c.id }); await load(); });
                      }}><Trash2 size={16} aria-hidden="true" /></button>
                    </li>
                  ))}
                </ul>
              </section>
            )}
          </div>
          <div class="w4 col"><Audit ask={d.ready ? (q) => { at.current = ""; void send(q); scrollTo(0, 0); } : null} /></div>
        </div>
      )}
    </div>
  );
}
