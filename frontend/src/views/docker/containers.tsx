// Containers on every managed server, asked live: what runs, what crashed, and start, stop, restart.
// Each server answers for itself, so a slow one does not hold up the rest.
import "../services/apps.css";
import { Explain } from "../ask/explain";
import { useEffect, useRef, useState } from "preact/hooks";
import { RefreshCw } from "lucide-preact";
import { read } from "../../api";
import { useDocker } from "../../docker-data";
import { PageHead } from "../../page-head";
import { stamp } from "../settings/common";
import { Skeleton } from "../../ui";
import { St } from "../dash/bits";
import { Confirm, Status, errMessage, op } from "../network/common";
import { dockerStatus } from "./status";
import { dockerTabs } from "./tabs";

export type Box = {
  name: string;
  image: string;
  status: string;
  tone: "ok" | "bad" | "idle";
  word: string;
  ports: string[];
  created: string;
  stack: string;
  own: boolean;
  cpu?: string;
  mem?: string;
};
type Server = { host_id: string; name: string };
type Answer = { docker: boolean; containers: Box[]; error?: string };
type Act = "start" | "stop" | "restart";

const DONE: Record<Act, string> = { start: "started", stop: "stopped", restart: "restarted" };
const base = "/app/apps/containers";
const boxHref = (host: string, name: string) => `${base}/${encodeURIComponent(host)}/${encodeURIComponent(name)}`;
const up = (c: Box) => c.word === "running" || c.word === "starting" || c.word === "unhealthy" || c.word === "restarting";
const cap = (s: string) => (s ? s[0].toUpperCase() + s.slice(1) : s);
const ORDER = { bad: 0, ok: 1, idle: 2 } as const;

/** Do it, and say what became of it: one that crashes on start is told as such, not as "started". */
function useAct(host: Server | null, done: (c: Box) => void) {
  const [busy, setBusy] = useState<ReadonlySet<string>>(new Set());
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  async function run(c: Box, act: Act) {
    if (!host) return;
    setBusy((old) => new Set(old).add(c.name));
    setError("");
    setNote("");
    try {
      const r = await op<{ container: Box }>("docker.act", { host_id: host.host_id, name: c.name, act });
      done(r.container);
      if (act !== "stop" && !up(r.container)) setError(`${c.name} was started but stopped again. Its log says why.`);
      else setNote(`${c.name} ${DONE[act]}.`);
    } catch (e) {
      setError(errMessage(e));
    } finally {
      setBusy((old) => new Set([...old].filter((n) => n !== c.name)));
    }
  }
  return { busy, error, note, run };
}

function Acts({ c, busy, run, all }: { c: Box; busy: boolean; run: (c: Box, act: Act) => void; all?: boolean }) {
  if (c.own) return <span class="s">OpsDesk itself</span>;
  if (!up(c)) {
    return <button type="button" class="bt" disabled={busy} onClick={() => run(c, "start")}>{busy ? "Starting…" : "Start"}</button>;
  }
  return (
    <>
      <Confirm label={busy ? "Working…" : "Restart"} title={`Restart ${c.name}?`} confirmLabel="Restart" busy={busy} secondary onConfirm={() => run(c, "restart")}>
        It is away for a few seconds.
      </Confirm>
      {all && (
        <Confirm label="Stop" title={`Stop ${c.name}?`} confirmLabel="Stop" busy={busy} secondary onConfirm={() => run(c, "stop")}>
          It stays stopped until you start it again.
        </Confirm>
      )}
    </>
  );
}

function ServerPart({ s, answer, find, change, again }: { s: Server; answer?: Answer; find: string; change: (c: Box) => void; again: () => void }) {
  const act = useAct(s, change);
  if (answer && !answer.docker && !answer.error) return null;
  const rows = (answer?.containers ?? [])
    .filter((c) => !find || `${c.name} ${c.image} ${c.stack} ${s.name}`.toLowerCase().includes(find))
    .sort((a, b) => ORDER[a.tone] - ORDER[b.tone] || a.name.localeCompare(b.name));
  if (answer && !answer.error && find && !rows.length) return null;
  return (
    <section class="docker-section" aria-label={`Containers on ${s.name}`}>
      <h2 class="docker-group ph-section"><span>{s.name}</span>{answer && !answer.error && <span>{rows.length} {rows.length === 1 ? "container" : "containers"}</span>}</h2>
      <Status error={act.error} note={act.note} />
      {!answer && <Skeleton rows={2} label={`Asking ${s.name}`} />}
      {answer?.error && (
        <p class="pad"><span class="error">{answer.error}</span> <button type="button" class="bt" onClick={again}>Try again</button></p>
      )}
      {answer && !answer.error && !rows.length && <p class="pad s">Docker runs here, without any containers.</p>}
      <ul class="rows">
        {rows.map((c) => (
          <li class="stackrow" key={c.name}>
            <span class="two">
              <a href={boxHref(s.host_id, c.name)}><strong>{c.name}</strong></a>
              <small>
                {c.status}
                {c.stack && c.stack !== c.name ? ` · ${c.stack}` : ""}
                {c.mem ? ` · ${c.cpu} · ${c.mem}` : ""}
              </small>
            </span>
            <St tone={c.tone}>{cap(c.word)}</St>
            <span class="acts">
              <a class="bt" href={boxHref(s.host_id, c.name)}>Log</a>
              <Acts c={c} busy={act.busy.has(c.name)} run={(x, a) => void act.run(x, a)} />
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}

export function ContainersView() {
  const d = useDocker(true);
  const { servers, answers } = d;
  const [find, setFind] = useState("");
  const status = dockerStatus(d);
  const all = Object.values(answers).flatMap((a) => a.containers);
  const waiting = servers ? servers.filter((s) => !answers[s.host_id]).length : 0;
  const without = (servers ?? []).filter((s) => answers[s.host_id] && !answers[s.host_id].docker);
  const q = find.trim().toLowerCase();
  return (
    <div class="docker-page">
      <PageHead title="Docker" status={status?.text} tone={status?.tone} tabs={dockerTabs("containers")} />
      <div class="docker-body">
        {d.errors.map((e) => <p class="error" role="alert" key={e}>{e}</p>)}
        {!servers && !d.errors.length && <Skeleton />}
        {servers && servers.length > 0 && (
          <p class="find-row">
            <input type="search" placeholder="Find a container" aria-label="Find a container" value={find} onInput={(e) => setFind(e.currentTarget.value)} />
          </p>
        )}
        {servers?.map((s) => (
          <ServerPart
            key={s.host_id}
            s={s}
            answer={answers[s.host_id]}
            find={q}
            again={() => void d.askServer(s.host_id)}
            change={(c) => d.updateContainer(s.host_id, c)}
          />
        ))}
        {servers && !servers.length && (
          <p class="muted">No servers yet. Add the servers that run your containers and they are listed here, with their logs.</p>
        )}
        {servers && servers.length > 0 && !waiting && !all.length && !Object.values(answers).some((a) => a.error) && (
          <p class="muted">No containers found. None of your managed servers runs Docker.</p>
        )}
        {without.length > 0 && all.length > 0 && <p class="s">No Docker on {without.map((s) => s.name).join(", ")}.</p>}
      </div>
    </div>
  );
}

type Line = [string, string];
const KEEP = 3000;
const LEVEL = /\b(error|err|fatal|panic|critical|exception|traceback|failed)\b|"level":"(error|fatal)"/i;

export function ContainerView({ host, name }: { host: string; name: string }) {
  const [server, setServer] = useState<Server | null>(null);
  const [c, setC] = useState<Box | null>(null);
  const [lines, setLines] = useState<Line[] | null>(null);
  const [count, setCount] = useState(200);
  const [cut, setCut] = useState(false);
  const [follow, setFollow] = useState(true);
  const [find, setFind] = useState("");
  const [error, setError] = useState("");
  const [turn, setTurn] = useState(0);
  const last = useRef("");
  const box = useRef<HTMLDivElement>(null);
  const atEnd = useRef(true);
  const act = useAct(server, (x) => (setC(x), setTurn((t) => t + 1)));

  useEffect(() => {
    // Only the server's name comes from here: without it the page shows the server's id.
    read<{ servers: Server[] }>("docker.servers").then((r) => setServer(r.servers.find((s) => s.host_id === host) ?? { host_id: host, name: host }), () => setServer({ host_id: host, name: host }));
  }, [host]);

  // The whole tail first, then only what is new, while the page is looked at.
  useEffect(() => {
    let stop = false;
    let timer = 0;
    last.current = "";
    async function get(first: boolean) {
      if (stop) return;
      if (first || !document.hidden) {
        try {
          const r = await read<{ container: Box; lines: Line[]; cut: boolean }>("docker.logs", { host_id: host, name, lines: first ? count : 1000, since: first ? "" : last.current });
          if (stop) return;
          setC((old) => ({ ...old, ...r.container }));
          if (first) setCut(r.cut);
          if (r.lines.length || first) setLines((old) => (first ? r.lines : [...(old ?? []), ...r.lines].slice(-KEEP)));
          last.current = r.lines.filter((l) => l[0]).at(-1)?.[0] || last.current;
          setError("");
        } catch (e) {
          if (stop) return;
          setError(errMessage(e));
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
  }, [host, name, count, follow, turn]);

  useEffect(() => {
    if (box.current && atEnd.current) box.current.scrollTop = box.current.scrollHeight;
  }, [lines, find]);

  const q = find.trim().toLowerCase();
  const shown = (lines ?? []).filter((l) => !q || l[1].toLowerCase().includes(q));
  function save() {
    const url = URL.createObjectURL(new Blob([(lines ?? []).map((l) => `${l[0]} ${l[1]}\n`).join("")], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `${name}.log`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  const status = c ? `${cap(c.word)}${c.status ? ` · ${c.status}` : ""}` : undefined;
  return (
    <div class="docker-page">
      <PageHead
        title={name}
        status={status}
        tone={c?.tone === "bad" ? "bad" : undefined}
        back={{ label: "Containers", href: base }}
        tabs={dockerTabs("containers")}
        actions={c ? <Acts c={c} busy={act.busy.size > 0} run={(x, a) => void act.run(x, a)} all /> : undefined}
      />
      <div class="docker-body">
        <Status error={act.error} note={act.note} />
        {c && (
          <section class="pn span" aria-label="Container">
            <ul class="rows">
              <li class="stackrow">
                <span class="two">
                  <strong class="num">{c.image}</strong>
                  <small>
                    on {server?.name ?? "…"}
                    {c.stack ? ` · stack ${c.stack}` : ""}
                    {c.ports.length ? ` · ${c.ports.length === 1 ? "port" : "ports"} ${c.ports.join(", ")}` : ""}
                  </small>
                </span>
              </li>
            </ul>
          </section>
        )}
        {c && <Explain kind="container" subject={`${host}/${name}`} label="Explain this log" saved />}
        <section class="pn span" aria-label="Log">
          <div class="pn-h logbar">
            <h2 class="ph-section">Log</h2>
            <input type="search" placeholder="Find in the log" aria-label="Find in the log" value={find} onInput={(e) => setFind(e.currentTarget.value)} />
            <select aria-label="How many lines" value={String(count)} onChange={(e) => setCount(Number(e.currentTarget.value))}>
              {[200, 500, 2000].map((n) => <option key={n} value={String(n)}>Last {n} lines</option>)}
            </select>
            <button type="button" class="bt" aria-pressed={follow} onClick={() => setFollow(!follow)}>{follow ? "Pause" : "Follow"}</button>
            <button type="button" class="bt" disabled={!lines?.length} onClick={save}>Save</button>
          </div>
          {error && (
            <p class="pad">
              <span class="error" role="alert">{error}</span>{" "}
              <button type="button" class="bt" onClick={() => setTurn((t) => t + 1)}><RefreshCw size={14} aria-hidden="true" /> Try again</button>
            </p>
          )}
          {!lines && !error && <Skeleton rows={6} label="Reading the log" />}
          {lines && (
            <div class="logbox" ref={box} tabIndex={0} role="log" aria-label={`Log of ${name}`} onScroll={(e) => { const b = e.currentTarget; atEnd.current = b.scrollHeight - b.scrollTop - b.clientHeight < 40; }}>
              {cut && !q && <p class="s">Older lines were left out: this log is very wordy.</p>}
              {!shown.length && <p class="s">{lines.length ? "No line has that text." : "This container has written nothing."}</p>}
              {shown.map((l, i) => (
                <div class={LEVEL.test(l[1]) ? "err" : undefined} key={`${l[0]}${i}`}>
                  {l[0] && <time title={stamp(Date.parse(l[0].slice(0, 23) + "Z") / 1000)}>{new Date(l[0].slice(0, 23) + "Z").toLocaleTimeString([], { hour12: false })}</time>}
                  {l[1]}
                </div>
              ))}
            </div>
          )}
          <p class="pad s">{follow ? "New lines appear by themselves." : "Paused."} The log is read from the server and not kept by OpsDesk.</p>
        </section>
      </div>
    </div>
  );
}
