import { Fragment } from "preact";
import { useEffect, useMemo, useState } from "preact/hooks";
import { read } from "../../../src/api";
import { useSearch } from "../../../src/router";
import { useTick, useTimeline } from "../../../src/store";
import type { TimelineEvent } from "../../../src/types";
import { openPage } from "../../nav";
import { usePhone } from "../stream/phone";
import { Explain } from "../updates/explain";
import { PageHead } from "../../../src/page-head";
import { LogsView } from "../../../src/views/activity/logs";
import "./history.css";

const PAGE = 200;
const RANGES = [
  ["0", "All time"],
  ["24", "Last 24 hours"],
  ["168", "Last 7 days"],
  ["720", "Last 30 days"],
] as const;

type Line = { event: TimelineEvent; group?: TimelineEvent[] };

function clock(ts: number): string {
  return new Date(ts * 1000).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

function dayLabel(ts: number): string {
  const date = new Date(ts * 1000);
  const now = new Date();
  if (date.toDateString() === now.toDateString()) return "Today";
  const yesterday = new Date(now);
  yesterday.setDate(now.getDate() - 1);
  if (date.toDateString() === yesterday.toDateString()) return "Yesterday";
  return date.toLocaleDateString(undefined, {
    weekday: "long",
    day: "numeric",
    month: "long",
  });
}

function isConnection(event: TimelineEvent): boolean {
  return event.type === "client_online" || event.type === "client_offline";
}

function grouped(events: TimelineEvent[]): Line[] {
  const out: Line[] = [];
  for (let i = 0; i < events.length;) {
    let j = i;
    while (j < events.length &&
      isConnection(events[j]) &&
      dayLabel(events[j].ts) === dayLabel(events[i].ts)) j++;
    if (j === i) j = i + 1;
    if (j - i >= 3) out.push({ event: events[i], group: events.slice(i, j) });
    else {
      for (const event of events.slice(i, j)) out.push({ event });
    }
    i = j;
  }
  return out;
}

function lineKey(line: Line): string {
  return line.group
    ? `group:${line.group.map((event) => event.id).join("-")}`
    : `event:${line.event.id}`;
}

function detailText(event: TimelineEvent): string {
  return [
    event.detail,
    event.who && event.who !== "system" ? `by ${event.who}` : "",
    event.ip && event.ip !== "-" ? `from ${event.ip}` : "",
  ].filter(Boolean).join(" · ");
}

function top(events: TimelineEvent[], key: (event: TimelineEvent) => string): [string, number][] {
  const counts = new Map<string, number>();
  for (const event of events) {
    const name = key(event);
    if (name) counts.set(name, (counts.get(name) ?? 0) + 1);
  }
  return [...counts].sort((a, b) => b[1] - a[1]).slice(0, 8);
}

function RunLog({ runId }: { runId: number }) {
  const phone = usePhone();
  const [log, setLog] = useState<string | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let alive = true;
    setLog(null);
    setError("");
    void read<{ log: string }>("timeline.run_log", { run_id: runId }).then(
      (result) => { if (alive) setLog(result.log); },
      (failure) => { if (alive) setError(failure instanceof Error ? failure.message : String(failure)); },
    );
    return () => { alive = false; };
  }, [runId]);
  return (
    <div class="hs-log">
      <h3>Run log</h3>
      {error ? <p class="hs-error" role="alert">{error}</p> :
        log === null ? <p class="hs-muted" role="status">Loading log…</p> :
          <>
            <pre>{log || "The run has no saved output."}</pre>
            {phone && <Explain kind="run" subject={String(runId)} label="Explain this log" area="explain" />}
          </>}
    </div>
  );
}

/** Another filtered link starts the list again. */
export function Screen({ path }: { path: string }) {
  if (path === "/activity/logs") return <LogsView />;
  return <Timeline key={useSearch()} />;
}

function Timeline() {
  const phone = usePhone();
  // Links elsewhere open it filtered: ?cat=updates, ?device=<id>, ?hours=24, ?q=words.
  const asked = new URLSearchParams(location.search);
  const cat = asked.get("cat") ?? "";
  const [kind, setKind] = useState(cat === "problems" || !cat ? cat : `cat:${cat}`);
  const [device, setDevice] = useState(asked.get("device") ?? "");
  const [hours, setHours] = useState(asked.get("hours") ?? "0");
  const [typed, setTyped] = useState(asked.get("q") ?? "");
  const [search, setSearch] = useState(typed);
  const [limit, setLimit] = useState(PAGE);
  const [selected, setSelected] = useState("");

  useEffect(() => {
    const timer = setTimeout(() => setSearch(typed), 300);
    return () => clearTimeout(timer);
  }, [typed]);

  const filter = useMemo(() => ({
    kind: kind === "actions" || kind === "alerts" || kind === "changes" ? kind : "",
    category: kind === "problems" ? "" : kind.startsWith("cat:")
      ? kind.slice(4) : "",
    device,
    since_hours: Number(hours) || 0,
    search,
    limit,
  }), [kind, device, hours, search, limit]);
  if (kind === "problems") filter.kind = "alerts";

  const { data, error } = useTimeline(filter);
  useTick(30);
  const events = data?.events ?? [];
  const lines = useMemo(() => grouped(events), [events]);
  const selectedLine = lines.find((line) => lineKey(line) === selected);

  useEffect(() => {
    if (!lines.length) {
      setSelected("");
      return;
    }
    if (!lines.some((line) => lineKey(line) === selected)) setSelected(lineKey(lines[0]));
  }, [lines, selected]);

  const changeFilter = () => setLimit(PAGE);
  const chooseRow = (key: string) => {
    setSelected(key);
    if (phone) requestAnimationFrame(() => document.querySelector<HTMLElement>(".hs-detail")?.scrollIntoView({ block: "nearest" }));
  };
  const moveSelection = (key: string, forward: boolean) => {
    const index = lines.findIndex((line) => lineKey(line) === key);
    if (index < 0) return;
    const next = lines[Math.max(0, Math.min(lines.length - 1, index + (forward ? 1 : -1)))];
    if (!next) return;
    const nextKey = lineKey(next);
    setSelected(nextKey);
    const row = document.querySelector<HTMLElement>(`[data-hs-row="${CSS.escape(nextKey)}"]`);
    row?.focus({ preventScroll: false });
  };

  const kindOptions = [
    ["", "Everything"],
    ["problems", "Problems"],
    ["actions", "Actions"],
    ["changes", "Changes"],
    ...(data?.categories ?? []).filter((category) => category.count || category.key === kind.slice(4))
      .map((category) => [`cat:${category.key}`, category.label] as const),
  ];

  const statistics: [string, [string, number][]][] = [
    ["Most often", top(events, (event) => event.label)],
    ["By device", top(events, (event) => event.device_name || "")],
    ["By person", top(events, (event) => (event.who === "system" ? "" : event.who ?? ""))],
  ].filter(([, rows]) => rows.length > 1) as [string, [string, number][]][];

  let lastDay = "";
  return (
    <div class="dk-page hs-page">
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

      <div class="hs-filters" aria-label="History filters">
        <label>
          <span>Kind</span>
          <select value={kind} onChange={(event) => {
            setKind(event.currentTarget.value);
            changeFilter();
          }}>
            {kindOptions.map(([value, label]) => <option value={value} key={value}>{label}</option>)}
          </select>
        </label>
        <label>
          <span>Machine</span>
          <select value={device} onChange={(event) => {
            setDevice(event.currentTarget.value);
            changeFilter();
          }}>
            <option value="">All machines</option>
            {device && data && !data.devices.some((item) => item.id === device) &&
              <option value={device}>{device}</option>}
            {data?.devices.map((item) => <option value={item.id} key={item.id}>{item.name}</option>)}
          </select>
        </label>
        <label>
          <span>Time</span>
          <select value={hours} onChange={(event) => {
            setHours(event.currentTarget.value);
            changeFilter();
          }}>
            {RANGES.map(([value, label]) => <option value={value} key={value}>{label}</option>)}
          </select>
        </label>
        <label class="hs-search">
          <span>Search</span>
          <input type="search" aria-label="Search activity" placeholder="Search"
            value={typed} onInput={(event) => setTyped(event.currentTarget.value)} />
        </label>
      </div>

      {phone && data && statistics.length > 0 && (
        <details class="hs-stats">
          <summary>Summary</summary>
          <div class="hs-statgrid">
            {statistics.map(([title, rows]) => (
              <section key={title} aria-label={title}>
                <h3>{title}</h3>
                {rows.map(([label, count]) => (
                  <div class="hs-statrow" key={label}>
                    <span>{label}</span>
                    <b>{count}</b>
                  </div>
                ))}
              </section>
            ))}
          </div>
        </details>
      )}

      {error ? (
        <p class="hs-error" role="alert">{error}</p>
      ) : !data ? (
        <p class="hs-muted" role="status">Loading history…</p>
      ) : (
        <div class="hs-work">
          <section class="hs-list" aria-label="History list" onKeyDown={(event) => {
            if (event.key === "Escape") setSelected("");
          }}>
            {!kind && data.categories.some((category) => category.quiet && category.count > 0) && (
              <p class="hs-muted hs-note" role="note">
                Not shown here: {data.categories.filter((category) => category.quiet && category.count > 0).map((category, index) => (
                  <Fragment key={category.key}>
                    {index > 0 && " and "}
                    <button type="button" class="hs-link" onClick={() => openPage(`/activity?cat=${encodeURIComponent(category.key)}`)}>{category.count} {category.key === "connections" ? `connection change${category.count === 1 ? "" : "s"}` : `routine background task${category.count === 1 ? "" : "s"}`}</button>
                  </Fragment>
                ))}
              </p>
            )}
            {events.length === 0 ? (
              <p class="hs-empty">Nothing here. Try fewer or different filters.</p>
            ) : (
              <table>
                <thead>
                  <tr><th>Time</th><th>What</th><th>Machine</th><th>Detail</th></tr>
                </thead>
                <tbody>
                  {lines.map((line) => {
                    const event = line.event;
                    const day = dayLabel(event.ts);
                    const head = day !== lastDay;
                    lastDay = day;
                    const key = lineKey(line);
                    const selectedRow = selected === key;
                    const machine = line.group
                      ? `${new Set(line.group.map((item) => item.device)).size} machines`
                      : event.device_name || event.device || event.client || "Server";
                    const detail = line.group
                      ? [...new Set(line.group.map((item) => item.device_name || item.device).filter(Boolean))].join(", ")
                      : detailText(event);
                    const problem = line.group
                      ? line.group.some((item) => item.kind === "alerts" || item.tone === "bad" || item.tone === "warn")
                      : event.kind === "alerts" || event.tone === "bad" || event.tone === "warn";
                    return (
                      <Fragment key={key}>
                        {head && <tr class="hs-day"><td colSpan={4}>{day}</td></tr>}
                        <tr
                          class={`hs-row${selectedRow ? " hs-selected" : ""}${problem ? " hs-problem" : ""}`}
                          tabIndex={0}
                          data-hs-row={key}
                          aria-selected={selectedRow}
                          onClick={() => chooseRow(key)}
                          onKeyDown={(keyboard) => {
                            if (keyboard.key === "ArrowDown" || keyboard.key === "ArrowUp") {
                              keyboard.preventDefault();
                              moveSelection(key, keyboard.key === "ArrowDown");
                            }
                            if (keyboard.key === "Enter") {
                              keyboard.preventDefault();
                              setSelected(key);
                            }
                          }}
                        >
                          <td class="hs-time">
                            {line.group
                              ? `${clock(line.group[line.group.length - 1].ts)}–${clock(event.ts)}`
                              : clock(event.ts)}
                          </td>
                          <td class="hs-what">
                            <strong>{line.group ? `${line.group.length} connection changes` : event.label}</strong>
                            {problem && <span class="hs-problem-badge">Problem</span>}
                          </td>
                          <td title={machine}>{machine}</td>
                          <td title={detail}>{detail || "—"}</td>
                        </tr>
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            )}
            {data.total > events.length && (
              <p class="hs-more">
                Showing {events.length} of {data.total}.{" "}
                {limit < 1000
                  ? <button type="button" class="hs-link" onClick={() => setLimit(limit + PAGE)}>Show more</button>
                  : "Search or pick a shorter time to see older rows."}
              </p>
            )}
          </section>

          <aside class="hs-detail" aria-label="Selected history detail">
            {!selectedLine ? (
              <p class="hs-empty">Choose a row to see details.</p>
            ) : selectedLine.group ? (
              <>
                <h3>{selectedLine.group.length} connection changes</h3>
                <dl>
                  <dt>Time</dt><dd>{dayLabel(selectedLine.event.ts)} · {clock(selectedLine.group[selectedLine.group.length - 1].ts)}–{clock(selectedLine.event.ts)}</dd>
                  <dt>Machines</dt><dd>{[...new Set(selectedLine.group.map((item) => item.device_name || item.device).filter(Boolean))].join(", ") || "Server"}</dd>
                </dl>
                <div class="hs-group">
                  {selectedLine.group.map((item) => (
                    <div key={item.id}>
                      <b>{item.label}</b>
                      <span>{clock(item.ts)} · {item.device_name || item.device || item.client || "Server"}</span>
                      {detailText(item) && <p>{detailText(item)}</p>}
                    </div>
                  ))}
                </div>
              </>
            ) : (() => {
              const event = selectedLine.event;
              const detail = detailText(event);
              return (
                <>
                  <h3>{event.label}</h3>
                  {(event.kind === "alerts" || event.tone === "bad" || event.tone === "warn") &&
                    <span class={`hs-tone hs-tone-${event.tone}`}>Problem</span>}
                  <dl>
                    <dt>Time</dt><dd>{dayLabel(event.ts)} · {new Date(event.ts * 1000).toLocaleString()}</dd>
                    <dt>Machine</dt>
                    <dd>
                      {phone && event.device
                        ? <a class="hs-devicelink" href={`/app/devices/${encodeURIComponent(event.device)}`}>{event.device_name || event.device}</a>
                        : event.device_name || event.device || event.client || "Server"}
                    </dd>
                    <dt>Kind</dt><dd>{event.kind}</dd>
                    <dt>Category</dt><dd>{data.categories.find((category) => category.key === event.category)?.label || event.category || "Other"}</dd>
                    {event.detail && <><dt>Detail</dt><dd>{event.detail}</dd></>}
                    {event.who && event.who !== "system" && <><dt>By</dt><dd>{event.who}</dd></>}
                    {event.ip && event.ip !== "-" && <><dt>From</dt><dd>{event.ip}</dd></>}
                    {detail && <><dt>Summary</dt><dd>{detail}</dd></>}
                  </dl>
                  {event.has_log && event.run_id !== undefined && <RunLog runId={event.run_id} />}
                </>
              );
            })()}
          </aside>
        </div>
      )}
    </div>
  );
}
