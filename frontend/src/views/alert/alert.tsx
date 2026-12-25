// One alert: what is wrong, since when, the end of the log, and what can be done about it. A tap on a
// phone's notification lands here; it offers what the buttons on the notification do, and more.
import { useEffect, useRef, useState } from "preact/hooks";
import { read } from "../../api";
import { ago } from "../../format";
import { ask } from "../../modal";
import { Bar } from "../../progress";
import { loadAlerts, onStream, useTick } from "../../store";
import type { BgJob } from "../../types";
import { Skeleton } from "../../ui";
import { Explain } from "../ask/explain";
import { St } from "../dash/bits";
import { errMessage, op, Status } from "../network/common";
import { usePartAction } from "../settings/common";
import { PageHead } from "../../page-head";
import "./alert.css";

export type OpenAlert = { id: string; title: string; text: string; since: number; snoozed: number; acked: boolean };
type Page = { alert: OpenAlert | null; fix: { label: string; ask: string } | null; log: { host_id: string; server: string; name: string } | null; page: string };
type Line = [string, string];

const TIMES: [number, string][] = [[1, "1 hour"], [8, "8 hours"], [24, "1 day"]];
const clock = (ts: number) => new Date(ts * 1000).toLocaleString([], { weekday: "short", hour: "2-digit", minute: "2-digit" });

export const quietWord = (a: OpenAlert) => (a.acked ? "Acknowledged" : a.snoozed * 1000 > Date.now() ? `Snoozed until ${clock(a.snoozed)}` : "");

function Log({ log }: { log: NonNullable<Page["log"]> }) {
  const [lines, setLines] = useState<Line[] | null>(null);
  const [error, setError] = useState("");
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (box.current) box.current.scrollTop = box.current.scrollHeight; // the newest line is the last one
  }, [lines]);
  useEffect(() => {
    read<{ lines: Line[] }>("docker.logs", { host_id: log.host_id, name: log.name, lines: 30 }).then((r) => setLines(r.lines), (e) => setError(errMessage(e)));
  }, [log.host_id, log.name]);
  return (
    <section class="pn span" aria-label="Log">
      <div class="pn-h"><h2>Last lines of its log</h2><a href={`/app/apps/containers/${encodeURIComponent(log.host_id)}/${encodeURIComponent(log.name)}`}>Whole log</a></div>
      {error ? <p class="pad error" role="alert">{error}</p> : !lines ? <Skeleton rows={4} label="Reading the log" /> : (
        <div class="logbox short" ref={box} tabIndex={0} role="log" aria-label={`Log of ${log.name}`}>
          {!lines.length && <p class="s">{log.name} has written nothing.</p>}
          {lines.map((l, i) => <div key={i}>{l[0] && <time>{new Date(`${l[0].slice(0, 23)}Z`).toLocaleTimeString([], { hour12: false })}</time>}{l[1]}</div>)}
        </div>
      )}
    </section>
  );
}

export function AlertView({ id }: { id: string }) {
  const [d, setD] = useState<Page | null>(null);
  const [error, setError] = useState("");
  const load = () => read<Page>("alerts.open", { id }).then((r) => (setD(r), setError("")), (e) => setError(errMessage(e)));
  const act = usePartAction(async () => { await load(); void loadAlerts(); }, false);
  const [job, setJob] = useState<BgJob | null>(null);
  useEffect(() => onStream("job", (j) => (j as BgJob).kind === `fix:${id}` && setJob(j as BgJob)), [id]);
  useTick(30);
  useEffect(() => {
    void load();
    const every = setInterval(() => document.hidden || void load(), 30000);
    return () => clearInterval(every);
  }, [id]);
  const run = (what: "fix" | "snooze" | "ack" | "wake", hours = 1) => act.run(() => op<{ message: string }>("alerts.act", { id, do: what, hours }), (r) => r.message);
  async function fix(f: NonNullable<Page["fix"]>) {
    const yes = await ask<boolean>(f.label, (close) => (
      <>
        <p>{f.ask}</p>
        <div class="btn-row"><button type="button" class="btn" onClick={() => close(true)}>{f.label}</button><button type="button" class="btn secondary" onClick={() => close()}>Cancel</button></div>
      </>
    ));
    if (yes) void run("fix");
  }
  const a = d?.alert;
  const quiet = a ? quietWord(a) : "";
  const busy = job?.state === "running" ? job : null;
  return (
    <>
      <PageHead
        title={a ? a.title : "This has cleared"}
        status={a ? quiet || "Wrong now" : "Fixed"}
        tone={a ? (quiet ? "warn" : "bad") : undefined}
        back={{ label: "Alerts", href: "/app/settings/alerts" }}
        actions={a && d.fix ? <button type="button" class="btn" disabled={!!busy || act.busy} onClick={() => void fix(d.fix!)}>{d.fix.label}</button> : undefined}
      />
      <div class="alert-page">
      {error && <p class="error" role="alert">{error}</p>}
      {!d && !error && <Skeleton rows={5} label="Reading the alert" />}
      {d && (
        <>
          <section class="alert-action" aria-label="What is wrong">
            <div class="alert-facts">
              <p class="alert-problem">{a ? a.text : "It is not wrong any more, so there is nothing to do."}</p>
              {a && a.since > 0 && <p class="s">Since {clock(a.since)}, {ago(a.since)}</p>}
              {busy && <><p class="s" role="status">{busy.detail || busy.label}</p><Bar share={null} label={busy.label} /></>}
              <div class="btn-row">
                {a && d.fix && <button type="button" class="btn" disabled={!!busy || act.busy} onClick={() => void fix(d.fix!)}>{d.fix.label}</button>}
                <a class={a && d.fix ? "btn secondary" : "btn"} href={d.page}>Show details</a>
              </div>
              <Status error={act.error} note={act.note} />
              {a && <Explain kind="alert" subject={id} label="Find out why" saved />}
            </div>
          </section>
          {a && (
            <section class="pn span" aria-label="Notifications about this">
              <div class="pn-h"><h2>Notifications about this</h2></div>
              <div class="pb flow">
                {quiet ? (
                  <div class="note-row">
                    <p>{a.acked ? "Quiet until it clears." : `Quiet until ${clock(a.snoozed)}. If it is still wrong then, you hear about it again.`}</p>
                    <button type="button" class="btn secondary" disabled={act.busy} onClick={() => void run("wake")}>{a.acked ? "Undo" : "Stop snoozing"}</button>
                  </div>
                ) : (
                  <div class="btn-row" role="group" aria-label="Snooze">
                    <span class="s">Snooze for</span>
                    {TIMES.map(([h, label]) => <button type="button" class="btn secondary" key={h} disabled={act.busy} onClick={() => void run("snooze", h)}>{label}</button>)}
                    <button type="button" class="btn secondary" disabled={act.busy} onClick={() => void run("ack")}>Until it clears</button>
                  </div>
                )}
              </div>
            </section>
          )}
          {d.log && <Log log={d.log} key={d.log.name} />}
        </>
      )}
    </div>
    </>
  );
}

/** On the Alerts page: what is wrong now, each a tap from what can be done about it. */
export function OpenAlerts({ rows }: { rows: OpenAlert[] }) {
  return (
    <section class="pn span" aria-label="Wrong now">
      <div class="pn-h"><h2>Wrong now</h2><span class="s">{rows.length}</span></div>
      <ul class="rows">
        {rows.map((a) => (
          <li key={a.id}>
            <a class="row-link" href={`/app/alerts/${encodeURIComponent(a.id)}`}>
              <span class="two"><strong>{a.title}</strong><small>{a.since > 0 ? `Since ${ago(a.since)}` : ""}</small></span>
              <St tone={quietWord(a) ? "warn" : "bad"}>{quietWord(a) || "Open"}</St>
            </a>
          </li>
        ))}
      </ul>
    </section>
  );
}
