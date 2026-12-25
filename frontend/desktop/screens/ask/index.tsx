// Ask OpsDesk in the desktop app: earlier questions and the audit on the left, the conversation with
// the question box on the right.
import { Trash2 } from "lucide-preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { usePoll } from "../../../src/poll";
import { call, read } from "../../../src/api";
import { ago } from "../../../src/format";
import { ask } from "../../../src/modal";
import { decode, navigate } from "../../../src/router";
import { onStream, useTick } from "../../../src/store";
import type { BgJob } from "../../../src/types";
import { type AskPage, takeWaiting } from "../../../src/views/ask/bits";
import { openPage } from "../../nav";
import { errText } from "../../pieces";
import { Audit } from "./audit";
import { Box } from "./box";
import { Problem } from "./explain";
import { RowMenu, type MenuAt } from "./menu";
import { TurnView } from "./turn";
import { PageHead } from "../../../src/page-head";
import "./ask.css";
import "./phone-ask.css";

type ChatRef = AskPage["chats"][number];

export function Screen({ path }: { path: string }) {
  const id = decode(path.split("?")[0].split("/").filter(Boolean)[1] ?? "");
  const [data, setData] = useState<AskPage | null>(null);
  const [error, setError] = useState("");
  const [steps, setSteps] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [actError, setActError] = useState("");
  const [menu, setMenu] = useState<MenuAt | null>(null);
  const at = useRef(id);
  at.current = id;
  const loadedFor = useRef("");
  const end = useRef<HTMLDivElement>(null);
  useTick(60);

  async function load(chat = at.current) {
    try {
      const r = await read<AskPage>("ask.view", { id: chat });
      if (chat === at.current) {
        loadedFor.current = chat;
        setData(r);
        setError("");
      }
    } catch (e) {
      setError(errText(e));
    }
  }

  async function send(question: string): Promise<boolean> {
    setBusy(true);
    setActError("");
    try {
      const r = await call<{ id: string; turn: string }>("ask.start", { question, id: at.current });
      if (r.id !== at.current) navigate(`/ask/${r.id}`);
      else await load();
      requestAnimationFrame(() => end.current?.scrollIntoView({ block: "nearest" }));
      return true;
    } catch (e) {
      setActError(errText(e));
      return false;
    } finally {
      setBusy(false);
    }
  }

  function askAbout(question: string) {
    at.current = ""; // a new question, not a follow-up
    void send(question);
  }

  async function remove(c: ChatRef) {
    const yes = await ask<boolean>("Delete this question?", (close) => (
      <div class="ak-confirm">
        <p>{c.title}</p>
        <p>Its answer goes too. This can not be undone.</p>
        <div class="dk-actions">
          <button type="button" class="dk-btn danger" onClick={() => close(true)}>Delete</button>
          <button type="button" class="dk-btn" onClick={() => close()}>Cancel</button>
        </div>
      </div>
    ));
    if (!yes) return;
    try {
      await call("ask.remove", { id: c.id });
      await load();
    } catch (e) {
      setActError(errText(e));
    }
  }

  useEffect(() => {
    void load(id);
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

  const chat = id && data?.chat?.id === id ? data.chat : null;
  const running = !!chat?.turns.some((t) => t.running);
  usePoll(load, running, 2500);

  const chats = (data?.chats ?? []).filter((c) => c.id !== id).slice(0, 8);
  const open = (chatId: string) => navigate(`/ask/${chatId}`);

  return (
    <>
    <PageHead
      title="Activity"
      status={!data && !error ? "Loading Ask" : error ? "Ask is not available" : data?.ready ? "Ready to answer" : "Ask needs to be set up"}
      tone={error ? "bad" : undefined}
      actions={chat ? <button type="button" class="dk-btn" onClick={() => navigate("/ask")}>New question</button> : undefined}
      tabs={[
        { label: "Timeline", href: "/app/activity", on: false },
        { label: "Logs", href: "/app/activity/logs", on: false },
        { label: "Ask and audits", href: "/app/ask", on: true },
      ]}
    />
    <div class="ak-screen">
      <aside class="ak-side" aria-label="Earlier questions and audits">
        <div class="ak-scroll">
          <section class="ak-sec" aria-labelledby="ak-questions">
            <header class="ak-sechead">
              <h3 id="ak-questions">Earlier questions</h3>
              <button type="button" class="dk-link" onClick={() => openPage("/activity")}>All activity</button>
            </header>
            {!data && !error && <p class="ak-muted" role="status">Loading…</p>}
            {data && chats.length === 0 && <p class="ak-muted">Questions you ask are kept here.</p>}
            <ul class="ak-qlist">
              {chats.map((c) => (
                <li
                  key={c.id}
                  class="ak-qrow"
                  onContextMenu={(e) => {
                    e.preventDefault();
                    setMenu({
                      x: e.clientX,
                      y: e.clientY,
                      title: c.title,
                      items: [
                        { label: "Open", run: () => open(c.id) },
                        { label: "Delete", danger: true, run: () => void remove(c) },
                      ],
                    });
                  }}
                >
                  <button
                    type="button"
                    class="ak-qopen"
                    title={c.title}
                    onClick={() => open(c.id)}
                    onKeyDown={(e) => {
                      if (e.key === "ArrowDown" || e.key === "ArrowUp" || e.key === "Home" || e.key === "End") {
                        e.preventDefault();
                        const rows = [...(e.currentTarget.closest(".ak-qlist")?.querySelectorAll<HTMLElement>(".ak-qopen") ?? [])];
                        const i = rows.indexOf(e.currentTarget);
                        const next = e.key === "Home" ? 0 : e.key === "End" ? rows.length - 1 : i + (e.key === "ArrowDown" ? 1 : -1);
                        rows[Math.max(0, Math.min(rows.length - 1, next))]?.focus();
                      } else if (e.key === "Delete") {
                        e.preventDefault();
                        void remove(c);
                      } else if (e.key === "Escape") {
                        e.currentTarget.blur();
                      }
                    }}
                  >
                    <span class="ak-qtitle">{c.title}</span>
                    <small>{ago(c.at)}</small>
                  </button>
                  <button type="button" class="ak-icon" aria-label={`Delete ${c.title}`} title="Delete" onClick={() => void remove(c)}>
                    <Trash2 size={14} aria-hidden="true" />
                  </button>
                </li>
              ))}
            </ul>
          </section>
          <Audit ready={!!data?.ready} onAsk={askAbout} />
        </div>
      </aside>

      <section class="ak-main" aria-label="Ask OpsDesk">
        <Problem text={error} />
        {!data && !error && <p class="ak-muted" role="status">Opening Ask…</p>}
        {data && !data.ready && (
          <div class="ak-notready">
            <p>{data.why_not}</p>
            <a class="dk-btn" href="/app/settings/integrations/ai">Connect one</a>
          </div>
        )}
        {data?.ready && (
          <>
            <div class="ak-thread" aria-label="Conversation">
              {id && !chat && loadedFor.current === id && <p class="ak-muted">That question is no longer there. Ask it again.</p>}
              {chat?.turns.map((t) => (
                <TurnView chat={chat.id} t={t} step={steps[t.id] || t.step} reload={() => load()} key={t.id} />
              ))}
              <div ref={end} />
            </div>
            <div class="ak-compose">
              <Box follow={!!chat} busy={busy || running} send={send} key={id} />
              <Problem text={actError} />
              {!chat && data.samples.length > 0 && (
                <div class="ak-samples">
                  {data.samples.map((s) => (
                    <button type="button" class="dk-btn" key={s} disabled={busy} onClick={() => void send(s)}>{s}</button>
                  ))}
                </div>
              )}
              <p class="ak-note">
                It looks things up, and changes nothing until you confirm it. The readings, names and log lines it
                needs go to {data.provider}. Passwords, keys and visitors' addresses are taken out first.
              </p>
            </div>
          </>
        )}
      </section>

      {menu && <RowMenu at={menu} onClose={() => setMenu(null)} />}
    </div>
    </>
  );
}
