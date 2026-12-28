// The one place for what happened: events, update runs and who did what, newest first. The filters
// live in the address (/app/activity?cat=updates&device=<id>), so other pages link straight to theirs.
import { Explain } from "../ask/explain";
import { Fragment } from "preact";
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { replaceSearch, useSearch } from "../../router";
import { useTick, useTimeline } from "../../store";
import type { TimelineEvent } from "../../types";
import { currentInView, Empty, Skeleton } from "../../ui";
import { errMessage } from "../network/common";
import { PageHead } from "../../page-head";
import "./activity.css";

const RANGES = [
  [0, "All time"],
  [24, "Last 24 hours"],
  [168, "Last 7 days"],
  [720, "Last 30 days"],
] as const;

function dayLabel(ts: number): string {
  const d = new Date(ts * 1000);
  const t = new Date();
  const same = (x: Date, y: Date) => x.toDateString() === y.toDateString();
  if (same(d, t)) return "Today";
  const y = new Date(t);
  y.setDate(t.getDate() - 1);
  if (same(d, y)) return "Yesterday";
  return d.toLocaleDateString(undefined, { weekday: "long", day: "numeric", month: "long" });
}

function clock(ts: number): string {
  return new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
}

const isLink = (e: TimelineEvent) => e.type === "client_online" || e.type === "client_offline";
type Line = { ev: TimelineEvent; group?: TimelineEvent[] };

/** Three or more devices coming and going in a row, on one day, become one line. */
function grouped(events: TimelineEvent[]): Line[] {
  const out: Line[] = [];
  for (let i = 0; i < events.length; ) {
    let j = i;
    while (j < events.length && isLink(events[j]) && dayLabel(events[j].ts) === dayLabel(events[i].ts)) j++;
    if (j - i >= 3) out.push({ ev: events[i], group: events.slice(i, j) });
    else for (const ev of events.slice(i, Math.max(j, i + 1))) out.push({ ev });
    i = Math.max(j, i + 1);
  }
  return out;
}

function top(events: TimelineEvent[], key: (e: TimelineEvent) => string): [string, number][] {
  const n = new Map<string, number>();
  for (const e of events) if (key(e)) n.set(key(e), (n.get(key(e)) ?? 0) + 1);
  return [...n].sort((a, b) => b[1] - a[1]).slice(0, 8);
}

/** The saved output of an update run, fetched when it is opened. */
function RunLog({ id }: { id: number }) {
  const [log, setLog] = useState<string | null>(null);
  const [err, setErr] = useState("");
  const get = () =>
    void read<{ log: string }>("timeline.run_log", { run_id: id }).then((r) => setLog(r.log), (e) => setErr(errMessage(e)));
  return (
    <details class="runlog" onToggle={(e) => e.currentTarget.open && log === null && get()}>
      <summary>Log</summary>
      {err ? <p class="error" role="alert">{err}</p> : <><pre class="cmd">{log ?? "Loading…"}</pre>{log !== null && <Explain kind="run" subject={String(id)} label="Explain this log" saved />}</>}
    </details>
  );
}

const PAGE = 200;

/** The two sides of Activity: what happened, and asking about it. */
export function TimelineView() {
  const q = new URLSearchParams(useSearch());
  const get = (k: string) => q.get(k) ?? "";
  const [device, cat, since, search] = [get("device"), get("cat"), Number(get("hours")) || 0, get("q")];
  const set = (change: Record<string, string>) => {
    setLimit(PAGE);
    replaceSearch({ ...Object.fromEntries(q), ...change });
  };
  const [typed, setTyped] = useState(search);
  const [limit, setLimit] = useState(PAGE);
  const [open, setOpen] = useState<Set<number>>(new Set());
  useEffect(() => {
    setTyped(search);
  }, [search]);
  useEffect(() => {
    if (typed === search) return;
    const t = setTimeout(() => {
      setLimit(PAGE);
      const latest = new URLSearchParams(location.search);
      replaceSearch({ ...Object.fromEntries(latest), q: typed });
    }, 300);
    return () => clearTimeout(t);
  }, [typed, search]);
  const problems = cat === "problems";
  const { data, error } = useTimeline({ kind: problems ? "alerts" : "", category: problems ? "" : cat, device, since_hours: since, search, limit });
  useTick(30);
  const known = data?.devices.some((d) => d.id === device);
  const events = data?.events ?? [];
  const cats = (data?.categories ?? []).filter((c) => c.count || c.key === cat);
  const name = new Map(data?.categories.map((c) => [c.key, c.label]));
  const quiet = cats.filter((c) => c.quiet && c.count);
  const chips: [string, string, number | null][] = [
    ["", "Everything", null],
    ["problems", "Problems", data?.alerts ?? 0],
    ...cats.map((c): [string, string, number] => [c.key, c.label, c.count]),
  ];
  let lastDay = "";
  const lines = (cat === "connections" ? events.map((ev): Line => ({ ev })) : grouped(events)).flatMap((l): Line[] =>
    l.group && open.has(l.group[l.group.length - 1].ts) ? [l, ...l.group.map((ev) => ({ ev }))] : [l],
  );
  const toggle = (ts: number) => setOpen((o) => new Set(o.has(ts) ? [...o].filter((x) => x !== ts) : [...o, ts]));
  return (
    <div class="board activity-page">
      <PageHead
        title="Activity"
        status={error ? "Activity is not available" : data ? `${data.total.toLocaleString()} ${data.total === 1 ? "event" : "events"}` : "Loading activity"}
        tone={error ? "bad" : undefined}
        tabs={[
          { label: "Timeline", href: "/app/activity", on: true },
          { label: "Logs", href: "/app/activity/logs", on: false },
          { label: "Ask and audits", href: "/app/ask", on: false },
        ]}
      />
      <div class="top-r">
          <input class="sel" type="search" aria-label="Search activity" placeholder="Search" value={typed} onInput={(e) => setTyped(e.currentTarget.value)} />
          <select class="sel" id="tl-device" aria-label="Device" value={device} onChange={(e) => set({ device: e.currentTarget.value })}>
            <option value="">All devices</option>
            {device && data && !known && <option value={device}>{device}</option>}
            {data?.devices.map((d) => <option value={d.id} key={d.id}>{d.name}</option>)}
          </select>
          <select class="sel" id="tl-range" aria-label="Time" value={since} onChange={(e) => set({ hours: e.currentTarget.value === "0" ? "" : e.currentTarget.value })}>
            {RANGES.map(([h, label]) => <option value={h} key={h}>{label}</option>)}
          </select>
      </div>
      <div class="cats" role="group" aria-label="Category">
        {chips.map(([k, label, n]) => (
          <button type="button" key={k} ref={cat === k ? currentInView : undefined} aria-pressed={cat === k} onClick={() => set({ cat: k })}>
            {label}
            {n !== null && <span class="num">{n}</span>}
          </button>
        ))}
      </div>
      {error && <p class="error" role="alert">{error}</p>}
      {!data && !error && <Skeleton />}
      {data && (
        <div class="grid12">
          <section class="pn w8" aria-label="Timeline">
            {!cat && quiet.length > 0 && (
              <p class="tl-quiet">
                Not shown here:{" "}
                {quiet.map((c, i) => (
                  <Fragment key={c.key}>
                    {i > 0 && " and "}
                    <button type="button" class="btn-link" onClick={() => set({ cat: c.key })}>
                      {c.count} {c.key === "connections" ? `connection change${c.count === 1 ? "" : "s"}` : `routine background task${c.count === 1 ? "" : "s"}`}
                    </button>
                  </Fragment>
                ))}
              </p>
            )}
            {events.length === 0 ? (
              <Empty title="Nothing here">{search || device || since || cat ? "Try fewer or different filters." : "Rows appear as things happen."}</Empty>
            ) : (
              <div class="tw">
                <table class="tl">
                  <thead>
                    <tr><th>Time</th><th>What</th><th>Device</th><th>Detail</th></tr>
                  </thead>
                  <tbody>
                    {lines.map(({ ev, group }) => {
                      const day = dayLabel(ev.ts);
                      const head = day !== lastDay;
                      lastDay = day;
                      const first = group?.[group.length - 1].ts ?? 0;
                      const detail = [ev.detail, ev.who && ev.who !== "system" ? `by ${ev.who}` : "", ev.ip && ev.ip !== "-" ? `from ${ev.ip}` : ""].filter(Boolean).join(" · ");
                      return (
                        <Fragment key={`${group ? "g" : ""}${ev.id}`}>
                          {head && <tr class="day"><td colspan={4}>{day}</td></tr>}
                          {group ? (
                            <tr>
                              <td class="num nw">{clock(first)}–{clock(ev.ts)}</td>
                              <td>
                                <strong>{group.length} connection changes</strong>{" "}
                                <button type="button" class="btn-link" aria-expanded={open.has(first)} onClick={() => toggle(first)}>
                                  {open.has(first) ? "Hide" : "Show"}
                                </button>
                              </td>
                              <td class="s">{new Set(group.map((e) => e.device)).size} devices</td>
                              <td class="s">{[...new Set(group.map((e) => e.device_name || e.device))].filter(Boolean).join(", ")}</td>
                            </tr>
                          ) : (
                            <tr>
                              <td class="num nw" title={new Date(ev.ts * 1000).toLocaleString()}>{clock(ev.ts)}</td>
                              <td>
                                <strong>{ev.label}</strong>
                                {ev.kind === "alerts" && <span class={`pill tone-${ev.tone}`}>Problem</span>}
                                {!cat && <small class="cat">{name.get(ev.category)}</small>}
                                {detail && <small class="tl-d">{detail}</small>}
                                {ev.has_log && ev.run_id !== undefined && <RunLog id={ev.run_id} />}
                              </td>
                              <td>{ev.device ? <a href={`/app/devices/${encodeURIComponent(ev.device)}`}>{ev.device_name || ev.device}</a> : <span class="s">{ev.client}</span>}</td>
                              <td class="s tl-again">{detail}</td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
            {data.total > events.length && (
              <p class="s err inline">
                Showing {events.length} of {data.total}.{" "}
                {limit < 1000 ? <button type="button" class="btn-link" onClick={() => setLimit(limit + PAGE)}>Show more</button> : "Search or pick a shorter time to see older ones."}
              </p>
            )}
          </section>
          <div class="w4 col">
            {([["Most often", top(events, (e) => e.label)], ["By device", top(events, (e) => e.device_name || "")], ["By person", top(events, (e) => (e.who === "system" ? "" : e.who ?? ""))]] as const).map(([title, rows]) =>
              rows.length > 1 ? (
                <section class="pn" aria-label={title} key={title}>
                  <div class="pn-h"><h2>{title}</h2></div>
                  <div class="facts">
                    {rows.map(([k, n]) => <div class="fact" key={k}><span>{k}</span><span class="num">{n}</span></div>)}
                  </div>
                </section>
              ) : null,
            )}
          </div>
        </div>
      )}
    </div>
  );
}
