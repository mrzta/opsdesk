// The right pane for a container: state, actions and its live log.
import { useEffect, useRef, useState } from "preact/hooks";
import { RefreshCw } from "lucide-preact";
import { read } from "../../../src/api";
import { toneClass } from "../../pieces";
import { containerAct, errText, ExplainButton, saveLines, StatusLine, useAct, confirmAsk } from "./common";
import { ContainerIcon } from "./icon";
import type { Act, Box, Line, Server } from "./types";
import { cap, containerAddress, stamp, up } from "./types";

const KEEP = 3000;
const LEVEL = /\b(error|err|fatal|panic|critical|exception|traceback|failed)\b|"level":"(error|fatal)"/i;
const DONE: Record<Act, string> = { start: "started", stop: "stopped", restart: "restarted" };

export function ContainerDetail({
  server,
  box,
  hostAddress,
  onChanged,
  onStack,
}: {
  server: Server;
  box: Box;
  hostAddress: string;
  onChanged: (updated: Box) => void;
  onStack?: () => void;
}) {
  const [c, setC] = useState(box);
  const [lines, setLines] = useState<Line[] | null>(null);
  const [count, setCount] = useState(200);
  const [cut, setCut] = useState(false);
  const [follow, setFollow] = useState(true);
  const [find, setFind] = useState("");
  const [logErr, setLogErr] = useState("");
  const [turn, setTurn] = useState(0);
  const last = useRef("");
  const boxRef = useRef<HTMLDivElement>(null);
  const atEnd = useRef(true);
  const act = useAct();

  useEffect(() => setC(box), [box]);

  useEffect(() => {
    let stop = false;
    let timer = 0;
    last.current = "";
    async function get(first: boolean) {
      if (stop) return;
      if (first || !document.hidden) {
        try {
          const r = await read<{ container: Box; lines: Line[]; cut: boolean }>("docker.logs", {
            host_id: server.host_id,
            name: box.name,
            lines: first ? count : 1000,
            since: first ? "" : last.current,
          });
          if (stop) return;
          setC((old) => ({ ...old, ...r.container }));
          if (first) setCut(r.cut);
          if (r.lines.length || first) setLines((old) => (first ? r.lines : [...(old ?? []), ...r.lines].slice(-KEEP)));
          last.current = r.lines.filter((l) => l[0]).at(-1)?.[0] || last.current;
          setLogErr("");
        } catch (e) {
          if (stop) return;
          setLogErr(errText(e));
          if (first) return;
        }
      }
      if (follow) timer = window.setTimeout(() => void get(false), 3000);
    }
    void get(true);
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [server.host_id, box.name, count, follow, turn]);

  useEffect(() => {
    if (boxRef.current && atEnd.current) boxRef.current.scrollTop = boxRef.current.scrollHeight;
  }, [lines, find]);

  const q = find.trim().toLowerCase();
  const shown = (lines ?? []).filter((l) => !q || l[1].toLowerCase().includes(q));
  const url = containerAddress(hostAddress, c);

  async function runAction(a: Act) {
    if (a !== "start") {
      const ok = await confirmAsk(
        `${a === "restart" ? "Restart" : "Stop"} ${c.name}?`,
        a === "restart" ? "It is away for a few seconds." : "It stays stopped until you start it again.",
        a === "restart" ? "Restart" : "Stop",
      );
      if (!ok) return;
    }
    await act.run(
      async () => {
        const updated = await containerAct(server.host_id, c.name, a);
        setC((old) => ({ ...old, ...updated }));
        onChanged(updated);
        setTurn((n) => n + 1);
        if (a !== "stop" && !up(updated)) throw new Error(`${c.name} was started but stopped again. Its log says why.`);
        return updated;
      },
      () => `${c.name} ${DONE[a]}.`,
    );
  }

  return (
    <div class="ap-detailbody">
      <div class="ap-dhead">
        <span class="ap-dicon"><ContainerIcon size={26} /></span>
        <div class="ap-title">
          <h2 class="ph-section">{c.name}</h2>
          <small>{server.name}{c.stack && (onStack ? <> · <button type="button" class="ap-linkbtn" onClick={onStack}>stack {c.stack}</button></> : ` · stack ${c.stack}`)}</small>
        </div>
        <span class={`ap-pill ${toneClass(c.tone)}`}>{cap(c.word)}</span>
      </div>

      <p class="ap-line">{c.status}{c.mem ? ` · ${c.cpu} · ${c.mem}` : ""}</p>
      <p class="ap-addressrow">
        <span class="ap-label">Image</span>
        <span class="ap-mono">{c.image}</span>
      </p>
      {(url || c.ports.length > 0) && (
        <p class="ap-addressrow">
          <span class="ap-label">Address</span>
          {url ? <a class="ap-address" href={url} target="_blank" rel="noopener noreferrer">{url}</a> : null}
          {c.ports.length > 0 && <span class="ap-mono">{c.ports.map((p) => `:${p}`).join(", ")}</span>}
        </p>
      )}

      <div class="ap-actions">
        {c.own ? (
          <span class="ap-muted">OpsDesk itself</span>
        ) : !up(c) ? (
          <button type="button" class="ap-btn primary" disabled={act.busy} onClick={() => void runAction("start")}>{act.busy ? "Starting…" : "Start"}</button>
        ) : (
          <>
            <button type="button" class="ap-btn primary" disabled={act.busy} onClick={() => void runAction("restart")}>{act.busy ? "Working…" : "Restart"}</button>
            <button type="button" class="ap-btn" disabled={act.busy} onClick={() => void runAction("stop")}>Stop</button>
          </>
        )}
        <ExplainButton kind="container" subject={`${server.host_id}/${c.name}`} label="Explain this log" />
      </div>
      <StatusLine error={act.error} note={act.note} />

      <section class="ap-section" aria-label="Log">
        <div class="ap-logbar">
          <h2 class="ph-section">Log</h2>
          <input type="search" class="ap-input" placeholder="Find in the log" aria-label="Find in the log" value={find} onInput={(e) => setFind(e.currentTarget.value)} />
          <select class="ap-select" aria-label="How many lines" value={String(count)} onChange={(e) => setCount(Number(e.currentTarget.value))}>
            {[200, 500, 2000].map((n) => <option key={n} value={String(n)}>Last {n} lines</option>)}
          </select>
          <button type="button" class="ap-btn" aria-pressed={follow} onClick={() => setFollow(!follow)}>{follow ? "Pause" : "Follow"}</button>
          <button type="button" class="ap-btn" disabled={!lines?.length} onClick={() => saveLines(c.name, lines ?? [])}>Save</button>
        </div>
        {logErr && (
          <p class="ap-err" role="alert">
            {logErr}{" "}
            <button type="button" class="ap-linkbtn" onClick={() => setTurn((n) => n + 1)}><RefreshCw size={13} aria-hidden="true" /> Try again</button>
          </p>
        )}
        {!lines && !logErr && <p class="ap-muted" role="status">Reading the log…</p>}
        {lines && (
          <div
            class="ap-log"
            ref={boxRef}
            tabIndex={0}
            role="log"
            aria-label={`Log of ${c.name}`}
            onScroll={(e) => {
              const b = e.currentTarget;
              atEnd.current = b.scrollHeight - b.scrollTop - b.clientHeight < 40;
            }}
          >
            {cut && !q && <p class="ap-muted">Older lines were left out: this log is very wordy.</p>}
            {!shown.length && <p class="ap-muted">{lines.length ? "No line has that text." : "This container has written nothing."}</p>}
            {shown.map((l, i) => (
              <div class={LEVEL.test(l[1]) ? "ap-logerr" : "ap-logline"} key={`${l[0]}${i}`}>
                {l[0] && <time title={stamp(Date.parse(l[0].slice(0, 23) + "Z") / 1000)}>{new Date(l[0].slice(0, 23) + "Z").toLocaleTimeString([], { hour12: false })}</time>}
                {l[1]}
              </div>
            ))}
          </div>
        )}
        <p class="ap-muted">{follow ? "New lines appear by themselves." : "Paused."} The log is read from the server and not kept by OpsDesk.</p>
      </section>
    </div>
  );
}
