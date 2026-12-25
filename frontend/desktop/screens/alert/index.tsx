// One alert: what happened, where, since when, the button that fixes it, quiet and explain.
import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { usePoll } from "../../../src/poll";
import { call, read } from "../../../src/api";
import { ago } from "../../../src/format";
import { ask } from "../../../src/modal";
import { decode } from "../../../src/router";
import { loadAlerts, onStream, serverNow, useTick } from "../../../src/store";
import { loadSettings } from "../../../src/settings-store";
import type { BgJob } from "../../../src/types";
import { openPage } from "../../nav";
import { PageHead } from "../../../src/page-head";
import { errText } from "../../pieces";
import "./alert.css";
import "./phone-alert.css";

type OpenAlert = { id: string; title: string; text: string; since: number; snoozed: number; acked: boolean };
type Page = {
  alert: OpenAlert | null;
  fix: { label: string; ask: string } | null;
  log: { host_id: string; server: string; name: string } | null;
  page: string;
};
type Line = [string, string];
type Turn = { id: string; running?: boolean; step?: string; answer?: string; error?: string };
type Chat = { id: string; turns: Turn[] };
type Item = { label: string; run: () => void; off?: boolean };
type MenuAt = { x: number; y: number; items: Item[] };

const SNOOZE: [number, string][] = [[1, "1 hour"], [8, "8 hours"], [24, "1 day"]];
const clock = (ts: number) => new Date(ts * 1000).toLocaleString([], { weekday: "short", hour: "2-digit", minute: "2-digit" });
const quietWord = (a: OpenAlert) =>
  a.acked ? "Acknowledged" : a.snoozed > serverNow() ? `Snoozed until ${clock(a.snoozed)}` : "";

function Menu({ at, close }: { at: MenuAt; close: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    el.style.left = `${Math.max(8, Math.min(at.x, innerWidth - el.offsetWidth - 8))}px`;
    el.style.top = `${Math.max(8, Math.min(at.y, innerHeight - el.offsetHeight - 8))}px`;
    el.querySelector<HTMLButtonElement>("button:not(:disabled)")?.focus();
    const outside = (e: MouseEvent) => !el.contains(e.target as Node) && close();
    addEventListener("mousedown", outside);
    return () => removeEventListener("mousedown", outside);
  }, [at, close]);
  return (
    <div
      class="al-menu" role="menu" tabIndex={-1} ref={ref}
      onContextMenu={(e) => e.preventDefault()}
      onKeyDown={(e) => {
        e.stopPropagation();
        if (e.key === "Escape") return close();
        if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
        e.preventDefault();
        const buttons = [...(ref.current?.querySelectorAll<HTMLButtonElement>("button:not(:disabled)") ?? [])];
        const i = buttons.indexOf(document.activeElement as HTMLButtonElement);
        buttons[(i + (e.key === "ArrowDown" ? 1 : -1) + buttons.length) % buttons.length]?.focus();
      }}
    >
      {at.items.map((m) => (
        <button key={m.label} type="button" role="menuitem" disabled={m.off} onClick={() => (close(), m.run())}>{m.label}</button>
      ))}
    </div>
  );
}

function Explain({ kind, subject, label, on, saved }: {
  kind: string; subject: string; label: string; on: boolean; saved?: boolean;
}) {
  const [chat, setChat] = useState<Chat | null>(null);
  const [step, setStep] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const now = useRef(subject);
  now.current = subject;
  const load = useCallback(() => read<{ chat: Chat | null }>("explain.view", { kind, ref: subject }).then(
    (r) => { if (now.current === subject) setChat(r.chat); },
    (e) => setError(errText(e)),
  ), [kind, subject]);

  useEffect(() => {
    setChat(null);
    setError("");
    if (on && saved) void load();
  }, [load, on, saved]);

  const turn = chat?.turns.at(-1);
  useEffect(() => {
    if (!turn?.running) return;
    const off = onStream("job", (raw) => {
      const j = raw as BgJob;
      if (j.kind !== `ask:${turn.id}`) return;
      if (j.state === "running") setStep(j.detail);
      else void load();
    });
    return () => off();
  }, [turn?.id, turn?.running, load]);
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
    <div class="al-explain">
      {!turn?.running && (
        <button type="button" class="dk-btn" disabled={busy} onClick={() => void start()}>
          {busy ? "Starting…" : turn ? "Look again" : label}
        </button>
      )}
      {turn?.running && <p class="dk-muted" role="status">{step || turn.step || "Reading what happened…"}</p>}
      {turn?.answer && <div class="al-answer">{turn.answer}</div>}
      {turn?.answer && (
        <button type="button" class="dk-link" onClick={() => openPage(`/ask/${encodeURIComponent(chat!.id)}`)}>
          Ask more about this
        </button>
      )}
      {(error || turn?.error) && <p class="dk-err" role="alert">{error || turn?.error}</p>}
    </div>
  );
}

function Log({ log }: { log: NonNullable<Page["log"]> }) {
  const [lines, setLines] = useState<Line[] | null>(null);
  const [error, setError] = useState("");
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [lines]);
  useEffect(() => {
    let alive = true;
    setLines(null);
    setError("");
    read<{ lines: Line[] }>("docker.logs", { host_id: log.host_id, name: log.name, lines: 30 }).then(
      (r) => alive && setLines(r.lines),
      (e) => alive && setError(errText(e)),
    );
    return () => { alive = false; };
  }, [log.host_id, log.name]);
  const whole = `/app/apps/containers/${encodeURIComponent(log.host_id)}/${encodeURIComponent(log.name)}`;
  return (
    <section class="al-slab" aria-label="Log">
      <div class="al-loghead">
        <h3>Last lines of its log</h3>
        <button type="button" class="dk-link" onClick={() => openPage(whole)}>Whole log</button>
      </div>
      {error ? (
        <p class="dk-err" role="alert">{error}</p>
      ) : !lines ? (
        <p class="dk-muted" role="status">Reading the log…</p>
      ) : (
        <div class="al-log" ref={box} tabIndex={0} role="log" aria-label={`Log of ${log.name}`}>
          {!lines.length && <p class="dk-muted">{log.name} has written nothing.</p>}
          {lines.map((l, i) => (
            <div class="al-line" key={i}>
              {l[0] && <time class="al-time">{new Date(`${l[0].slice(0, 23)}Z`).toLocaleTimeString([], { hour12: false })}</time>}
              <span class="al-logtext">{l[1]}</span>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

export function Screen({ path }: { path: string }) {
  const id = decode(path.slice("/alerts/".length).split("?")[0]);
  return <Alert key={id} id={id} />;
}

function Alert({ id }: { id: string }) {
  const [d, setD] = useState<Page | null>(null);
  const [loadError, setLoadError] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const [actError, setActError] = useState("");
  const [job, setJob] = useState<BgJob | null>(null);
  const [menu, setMenu] = useState<MenuAt | null>(null);
  const [aiOn, setAiOn] = useState(false);
  const closeMenu = useCallback(() => setMenu(null), []);
  const load = useCallback(() => read<Page>("alerts.open", { id }).then(
    (r) => (setD(r), setLoadError("")),
    (e) => setLoadError(errText(e)),
  ), [id]);

  useTick(30);
  useEffect(() => {
    let alive = true;
    read<{ areas: string[] }>("ai.ready").then((r) => alive && setAiOn(r.areas.includes("explain")), () => {});
    return () => { alive = false; };
  }, []);
  useEffect(() => {
    void load();
    const every = setInterval(() => document.hidden || void load(), 30000);
    return () => clearInterval(every);
  }, [load]);
  useEffect(() => onStream("job", (raw) => {
    const j = raw as BgJob;
    if (j.kind !== `fix:${id}`) return;
    setJob(j);
    if (j.state !== "running") void load();
  }), [id, load]);

  async function run(what: "fix" | "snooze" | "ack" | "wake", hours = 1) {
    setBusy(true);
    setNote("");
    setActError("");
    try {
      const r = await call<{ message: string }>("alerts.act", { id, do: what, hours });
      await Promise.all([load(), loadAlerts(), loadSettings()]);
      setNote(r.message);
    } catch (e) {
      setActError(errText(e));
    } finally {
      setBusy(false);
    }
  }
  async function fix(f: NonNullable<Page["fix"]>) {
    const yes = await ask<boolean>(f.label, (close) => (
      <div class="dk-form">
        <p>{f.ask}</p>
        <div class="dk-actions">
          <button type="button" class="dk-btn primary" onClick={() => close(true)}>{f.label}</button>
          <button type="button" class="dk-btn" onClick={() => close()}>Cancel</button>
        </div>
      </div>
    ));
    if (yes) void run("fix");
  }

  const a = d?.alert;
  const quiet = a ? quietWord(a) : "";
  const busyJob = job?.state === "running" ? job : null;

  function openMenu(e: MouseEvent) {
    if ((e.target as HTMLElement).closest(".al-menu")) return;
    e.preventDefault();
    const items: Item[] = [];
    if (a && d?.fix) items.push({ label: d.fix.label, run: () => void fix(d.fix!), off: !!busyJob || busy });
    if (a && quiet) {
      items.push({ label: a.acked ? "Undo" : "Stop snoozing", run: () => void run("wake"), off: busy });
    } else if (a) {
      for (const [h, label] of SNOOZE) items.push({ label: `Snooze for ${label}`, run: () => void run("snooze", h), off: busy });
      items.push({ label: "Until it clears", run: () => void run("ack"), off: busy });
    }
    if (d) items.push({ label: "Show details", run: () => openPage(d.page) });
    items.push({ label: "Refresh", run: () => void load() });
    const box = (e.currentTarget as HTMLElement).getBoundingClientRect();
    setMenu({ x: e.clientX || box.left + 24, y: e.clientY || box.top + 24, items });
  }

  return (
    <>
      <PageHead
        title={a ? a.title : "This has cleared"}
        status={a ? quiet || "Wrong now" : "Fixed"}
        tone={a ? (quiet ? "warn" : "bad") : undefined}
        back={{ label: "Alerts", href: "/app/settings/alerts" }}
        actions={a && d.fix ? <button type="button" class="dk-btn primary" disabled={!!busyJob || busy} onClick={() => void fix(d.fix!)}>{d.fix.label}</button> : undefined}
      />
      <div class="al-page" onContextMenu={openMenu}>
      {loadError && (
        <p class="dk-err" role="alert">{loadError} <button type="button" class="dk-link" onClick={() => void load()}>Try again</button></p>
      )}
      {!d && !loadError && <p class="dk-muted" role="status">Reading the alert…</p>}
      {d && (
        <>
          <button
            type="button"
            class="al-touch-actions"
            onClick={(e) => {
              const r = e.currentTarget.getBoundingClientRect();
              openMenu({ preventDefault: () => {}, target: e.currentTarget, currentTarget: e.currentTarget, clientX: r.left, clientY: r.bottom } as unknown as MouseEvent);
            }}
          >
            Alert actions
          </button>
          <p class="al-text">{a ? a.text : "It is not wrong any more, so there is nothing to do."}</p>
          {a && a.since > 0 && <p class="al-since">Since {clock(a.since)}, {ago(a.since)}</p>}
          {busyJob && (
            <div class="al-status" role="status">
              <p class="dk-muted">{busyJob.detail || busyJob.label}</p>
              <span class="dk-bar" role="progressbar" aria-label={busyJob.label}>
                <svg viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true">
                  <rect class="dk-fill" x="0" y="0" width="100" height="6" />
                </svg>
              </span>
            </div>
          )}
          <div class="al-acts">
            {a && d.fix && (
              <button type="button" class="dk-btn primary" disabled={!!busyJob || busy} onClick={() => void fix(d.fix!)}>
                {d.fix.label}
              </button>
            )}
            <button type="button" class="dk-btn" onClick={() => openPage(d.page)}>Show details</button>
          </div>
          {actError && <p class="dk-err" role="alert">{actError}</p>}
          {note && <p class="dk-ok" role="status">{note}</p>}
          {a && (
            <div class="al-quiet">
              {quiet ? (
                <>
                  <span class="al-quiettext">
                    {a.acked ? "Quiet until it clears." : `Quiet until ${clock(a.snoozed)}. If it is still wrong then, you hear about it again.`}
                  </span>
                  <button type="button" class="dk-btn" disabled={busy} onClick={() => void run("wake")}>
                    {a.acked ? "Undo" : "Stop snoozing"}
                  </button>
                </>
              ) : (
                <>
                  <span class="al-quiettext">Snooze for</span>
                  {SNOOZE.map(([h, label]) => (
                    <button type="button" class="dk-btn" key={h} disabled={busy} onClick={() => void run("snooze", h)}>{label}</button>
                  ))}
                  <button type="button" class="dk-btn" disabled={busy} onClick={() => void run("ack")}>Until it clears</button>
                </>
              )}
            </div>
          )}
          {a && <Explain kind="alert" subject={id} label="Find out why" on={aiOn} saved />}
          {actError.length > 30 && <Explain kind="error" subject={actError.slice(0, 600)} label="What does this mean?" on={aiOn} key={actError} />}
          {d.log && <Log log={d.log} key={d.log.name} />}
        </>
      )}
      {menu && <Menu at={menu} close={closeMenu} />}
    </div>
    </>
  );
}
