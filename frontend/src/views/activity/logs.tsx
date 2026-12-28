// The shared log list: the website and the Windows app use this same view.
import { useEffect, useRef, useState } from "preact/hooks";
import { read } from "../../api";
import { copyText, failText } from "../../crash";
import { PageHead } from "../../page-head";
import { replaceSearch, useSearch } from "../../router";
import "../../../desktop/screens/history/logs.css";

type AppName = "server" | "web" | "windows" | "android";
type LevelName = "info" | "warn" | "error";

type LogLine = {
  id: number;
  at: number;
  app: AppName;
  device: string;
  version: string;
  level: LevelName;
  part: string;
  text: string;
};

type LogsResult = {
  lines: LogLine[];
  more: boolean;
  apps: string[];
  devices: string[];
  kept_days: number;
  total: number;
};

const MOST = 1000;

const APPS: [string, string][] = [
  ["", "All apps"],
  ["server", "Server"],
  ["web", "Website"],
  ["windows", "Windows app"],
  ["android", "Android app"],
];

// Words for the short names in the log; "app" says nothing the app's own name doesn't.
const PARTS: Record<string, string> = {
  vpn: "VPN", exit: "exit node", update: "updates", agent: "managing this PC", page: "page", "sign-in": "signing in",
  helper: "system helper", jobs: "background job", crash: "crash", app: "",
};

function appName(app: string): string {
  return APPS.find(([value]) => value === app)?.[1] || app;
}

function clock(at: number): string {
  const date = new Date(at * 1000);
  if (Number.isNaN(date.getTime())) return String(at);
  const time = date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
  if (date.toDateString() === new Date().toDateString()) return time;
  return `${date.toLocaleDateString("en-GB", { day: "numeric", month: "short" })} ${time}`;
}

function exactTime(at: number): string {
  const date = new Date(at * 1000);
  if (Number.isNaN(date.getTime())) return String(at);
  return date.toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "medium" });
}

function isoTime(at: number): string | undefined {
  const date = new Date(at * 1000);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

function newest(lines: LogLine[]): LogLine[] {
  const unique = new Map<number, LogLine>();
  for (const line of lines) unique.set(line.id, line);
  return [...unique.values()].sort((a, b) => b.at - a.at || b.id - a.id).slice(0, MOST);
}

function highest(lines: LogLine[]): number {
  let id = 0;
  for (const line of lines) if (line.id > id) id = line.id;
  return id;
}

export function LogsView() {
  const search = useSearch();
  const params = new URLSearchParams(search);
  const app = APPS.some(([value]) => value === params.get("app")) ? (params.get("app") || "") : "";
  const device = params.get("device") || "";
  const level = params.get("level") === "warn" ? "warn" : "";
  const q = params.get("q") || "";
  const filterKey = `${app}|${device}|${level}|${q}`;

  const [typed, setTyped] = useState(q);
  const [lines, setLines] = useState<LogLine[]>([]);
  const [pending, setPending] = useState<LogLine[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [failed, setFailed] = useState("");
  const [olderFailed, setOlderFailed] = useState("");
  const [more, setMore] = useState(false);
  const [devices, setDevices] = useState<string[]>([]);
  const [total, setTotal] = useState(0);
  const [keptDays, setKeptDays] = useState(30);
  const [open, setOpen] = useState<number | null>(null);
  const [copied, setCopied] = useState<number | null>(null);
  const [reload, setReload] = useState(0);

  const linesRef = useRef<LogLine[]>([]);
  const pendingRef = useRef<LogLine[]>([]);
  const atTopRef = useRef(true);
  const epochRef = useRef(0);
  const loadSeqRef = useRef(0);
  const seenRef = useRef(0); // the highest id the server has answered with
  const gapRef = useRef<boolean | null>(null); // set: the waiting lines replace the list; says if there are older ones
  const listRef = useRef(0); // goes up when the list is replaced

  useEffect(() => setTyped(q), [q]);
  useEffect(() => {
    if (typed === q) return;
    const timer = setTimeout(() => {
      replaceSearch({
        app,
        device,
        level,
        q: typed,
      });
    }, 300);
    return () => clearTimeout(timer);
  }, [typed, q, app, device, level]);

  useEffect(() => {
    linesRef.current = lines;
  }, [lines]);
  useEffect(() => {
    pendingRef.current = pending;
  }, [pending]);

  useEffect(() => {
    const update = () => {
      const main = document.querySelector<HTMLElement>(".dk-main");
      atTopRef.current = main ? main.scrollTop <= 2 : window.scrollY <= 2;
    };
    update();
    const main = document.querySelector<HTMLElement>(".dk-main");
    window.addEventListener("scroll", update, true);
    main?.addEventListener("scroll", update);
    return () => {
      window.removeEventListener("scroll", update, true);
      main?.removeEventListener("scroll", update);
    };
  }, []);

  useEffect(() => {
    const epoch = ++epochRef.current;
    const loadSeq = ++loadSeqRef.current;
    setLines([]);
    setPending([]);
    setLoading(true);
    setFailed("");
    setOlderFailed("");
    setLoadingOlder(false);
    setMore(false);
    setOpen(null);
    seenRef.current = 0;
    gapRef.current = null;
    pendingRef.current = [];
    const input = { app, device, level, q, limit: 100 };
    void read<LogsResult>("logs.list", input).then(
      (result) => {
        if (epochRef.current !== epoch || loadSeqRef.current !== loadSeq) return;
        const next = newest(result.lines);
        seenRef.current = highest(next);
        setLines(next);
        linesRef.current = next;
        setPending([]);
        pendingRef.current = [];
        setMore(result.more);
        setDevices(result.devices ?? []);
        setTotal(result.total);
        setKeptDays(result.kept_days || 30);
        setLoading(false);
      },
      (error) => {
        if (epochRef.current !== epoch || loadSeqRef.current !== loadSeq) return;
        setFailed(failText(error));
        setLoading(false);
      },
    );
  }, [filterKey, reload]);

  // Puts the waiting lines on screen: added to the list, or in its place when there would be a hole.
  const take = (waiting: LogLine[]) => {
    const older = gapRef.current;
    const next = older === null ? newest([...waiting, ...linesRef.current]) : waiting;
    if (older !== null) {
      gapRef.current = null;
      listRef.current++;
      setMore(older);
      setLoadingOlder(false);
    }
    pendingRef.current = [];
    setPending([]);
    linesRef.current = next;
    setLines(next);
  };

  const ready = !loading && !failed;
  useEffect(() => {
    if (!ready) return;
    const epoch = epochRef.current;
    let inFlight = false;
    const timer = setInterval(() => {
      if (document.visibilityState !== "visible" || inFlight) return;
      inFlight = true;
      const after = Math.max(seenRef.current, highest(linesRef.current), highest(pendingRef.current));
      const ask = (from: Record<string, number>) => read<LogsResult>("logs.list", { app, device, level, q, limit: 200, ...from });
      // More new lines than one answer holds would leave a hole: then take the newest afresh.
      void ask({ after }).then(async (result) => ({ result, fresh: result.more ? await ask({}) : null })).then(
        ({ result, fresh }) => {
          if (epochRef.current !== epoch) return;
          setDevices(result.devices ?? []);
          setKeptDays(result.kept_days || 30);
          setTotal(result.total);
          seenRef.current = Math.max(after, highest(result.lines), highest(fresh?.lines ?? []));
          if (fresh) {
            gapRef.current = fresh.more;
            pendingRef.current = [];
          }
          const incoming = newest((fresh ?? result).lines);
          const waiting = newest([...pendingRef.current, ...incoming]);
          if (atTopRef.current) {
            take(waiting);
          } else if (incoming.length) {
            pendingRef.current = waiting;
            setPending(waiting);
          }
        },
        () => {
          // A live poll failure does not replace the last successful list.
        },
      ).finally(() => {
        inFlight = false;
      });
    }, 10_000);
    return () => clearInterval(timer);
  }, [filterKey, ready]);

  const change = (values: Record<string, string>) => {
    const next = { app, device, level, q, ...values };
    replaceSearch(next);
  };

  const showPending = () => take(pendingRef.current);
  const shownIds = new Set(lines.map((line) => line.id));
  const unseen = pending.filter((line) => !shownIds.has(line.id)).length;

  const showOlder = () => {
    if (loadingOlder || lines.length === 0) return;
    const before = lines[lines.length - 1].id; // the oldest shown: the server goes on from its time
    setLoadingOlder(true);
    setOlderFailed("");
    const epoch = epochRef.current;
    const list = listRef.current;
    void read<LogsResult>("logs.list", { app, device, level, q, before, limit: 200 }).then(
      (result) => {
        if (epochRef.current !== epoch || listRef.current !== list) return;
        const next = newest([...linesRef.current, ...result.lines]);
        linesRef.current = next;
        setLines(next);
        setMore(result.more);
        setLoadingOlder(false);
      },
      (error) => {
        if (epochRef.current !== epoch) return;
        setOlderFailed(failText(error));
        setLoadingOlder(false);
      },
    );
  };

  return (
    <div class="board logs-page">
      <PageHead
        title="Activity"
        status={failed ? "Logs are not available" : loading ? "Loading logs" : `${total.toLocaleString()} ${total === 1 ? "line" : "lines"}`}
        tone={failed ? "bad" : undefined}
        tabs={[
          { label: "Timeline", href: "/app/activity", on: false },
          { label: "Logs", href: "/app/activity/logs", on: true },
          { label: "Ask and audits", href: "/app/ask", on: false },
        ]}
      />

      <div class="logs-filters" role="group" aria-label="Log filters">
        <select aria-label="App" value={app} onChange={(event) => change({ app: event.currentTarget.value })}>
          {APPS.map(([value, label]) => <option value={value} key={value}>{label}</option>)}
        </select>
        {(devices.length > 0 || device) && (
          <select aria-label="Device" value={device} onChange={(event) => change({ device: event.currentTarget.value })}>
            <option value="">All devices</option>
            {device && !devices.includes(device) && <option value={device}>{device}</option>}
            {devices.map((name) => <option value={name} key={name}>{name}</option>)}
          </select>
        )}
        <label class="logs-problems">
          <input
            type="checkbox"
            checked={level === "warn"}
            onChange={(event) => change({ level: event.currentTarget.checked ? "warn" : "" })}
          />
          <span>Problems only</span>
        </label>
        <input
          type="search"
          aria-label="Search logs"
          placeholder="Search the logs"
          value={typed}
          onInput={(event) => setTyped(event.currentTarget.value)}
        />
      </div>

      {unseen > 0 && (
        <button type="button" class="logs-new" onClick={showPending}>
          {unseen} new {unseen === 1 ? "line" : "lines"}
        </button>
      )}

      {failed ? (
        <div class="logs-state">
          <p class="logs-bad" role="alert">{failed}</p>
          <button type="button" class="logs-btn" onClick={() => setReload((value) => value + 1)}>Try again</button>
        </div>
      ) : loading ? (
        <p class="logs-state" role="status">Loading logs…</p>
      ) : lines.length === 0 ? (
        <p class="logs-state">{app || device || level || q ? "Nothing matches." : "Nothing logged yet."}</p>
      ) : (
        <div class="logs-list" aria-label="Log lines">
          {lines.map((line) => {
            const isOpen = open === line.id;
            return (
              <div class={`logs-entry logs-${line.level}`} key={line.id}>
                <button
                  type="button"
                  class="logs-row"
                  aria-expanded={isOpen}
                  onClick={() => setOpen(isOpen ? null : line.id)}
                >
                  <span class="logs-text">
                    {line.level === "warn" && <span class="logs-level logs-level-warn">Warning</span>}
                    {line.level === "error" && <span class="logs-level logs-level-error">Error</span>}
                    {line.text}
                  </span>
                  <span class="logs-facts">
                    <time dateTime={isoTime(line.at)} title={exactTime(line.at)}>{clock(line.at)}</time>
                    {[appName(line.app), line.device, PARTS[line.part] ?? line.part].filter(Boolean).map((fact) => ` · ${fact}`).join("")}
                  </span>
                  <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><path d="m4 6 4 4 4-4" /></svg>
                </button>
                {isOpen && (
                  <div class="logs-detail">
                    <p>{exactTime(line.at)}{line.version ? ` · version ${line.version}` : ""}</p>
                    <pre>{line.text}</pre>
                    <button
                      type="button"
                      class="logs-btn"
                      onClick={() => void copyText(line.text).then((ok) => {
                        if (!ok) return;
                        setCopied(line.id);
                        setTimeout(() => setCopied((value) => value === line.id ? null : value), 1500);
                      })}
                    >
                      {copied === line.id ? "Copied" : "Copy"}
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {ready && more && lines.length >= MOST && (
        <p class="logs-state">These are the newest {MOST.toLocaleString("en-GB")}. Search or pick a device to see older ones.</p>
      )}
      {ready && olderFailed && <p class="logs-bad" role="alert">{olderFailed}</p>}
      {ready && more && lines.length < MOST && (
        <div class="logs-more">
          <button type="button" class="logs-btn" disabled={loadingOlder} onClick={showOlder}>
            {loadingOlder ? "Loading…" : "Show older"}
          </button>
        </div>
      )}

      <p class="logs-foot">Kept for {keptDays} days on your server.</p>
    </div>
  );
}
