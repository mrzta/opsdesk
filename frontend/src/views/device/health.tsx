// Health tab for a managed device, one page read from top to bottom: what needs attention and why, the figures
// now, the busiest programs, history, disks and drives, services and the alert rules.
import { useEffect, useRef, useState } from "preact/hooks";
import { read } from "../../api";
import { type DeviceHealth, type Drive, useLiveMetrics } from "../../device-store";
import { ago, bytes } from "../../format";
import { load, useAlerts } from "../../store";
import { isWindowsPc, type Device } from "../../types";
import { Confirm, Status, errMessage, op, useAction } from "../network/common";
import { DeviceAlertRules } from "../settings/device-rules";
import {
  DRIVE_WORD as WORD, filesHref, limit, loadLimit, problems, RANGE_TITLE, readMachine, sentence, serviceSummary, stateWord, steadyOrder,
  type By, type Problem, type Program,
} from "./health-model";

type ChartData = {
  metric: string;
  scale: number;
  threshold_y: number;
  threshold_label: string;
  points: string;
  fleet_points: string;
  dots: { x: number; y: number; value: number; time: string }[];
  labels: { x: number; text: string }[];
  table_rows: { time: string; value: number }[];
  unit: string;
  y_ticks: { y: number; text: string }[];
  has_data: boolean;
};

const METRICS = [
  ["cpu", "CPU"],
  ["mem", "Memory"],
  ["disk", "Disk"],
  ["load", "Load"],
] as const;

const RANGES = [
  ["1h", "1 h"],
  ["24h", "24 h"],
  ["7d", "7 d"],
] as const;

function MetricChart({ chart, hostName, range, dim }: { chart: ChartData; hostName: string; range: string; dim: boolean }) {
  const label = METRICS.find(([k]) => k === chart.metric)?.[1] ?? chart.metric.toUpperCase();
  return (
    <div class={dim ? "dim" : ""}>
      <svg
        class="dev-chart"
        viewBox="0 0 1200 220"
        role="img"
        aria-label={`${label} chart for ${hostName} over ${range}`}
      >
        <title>{`${label} for ${hostName} over ${range}`}</title>
        {chart.y_ticks.map((t, i) => (
          <g key={i}>
            <line class="chart-grid" x1="56" y1={t.y} x2="1180" y2={t.y} />
            <text class="chart-label" x="48" y={t.y + 4} text-anchor="end">{t.text}</text>
          </g>
        ))}
        {chart.labels.map((l, i) => (
          <text
            key={i}
            class="chart-label"
            x={l.x}
            y="210"
            text-anchor={i === 0 ? "start" : i === chart.labels.length - 1 ? "end" : "middle"}
          >
            {l.text}
          </text>
        ))}
        {chart.fleet_points && <polyline class="chart-fleet" points={chart.fleet_points} />}
        <line class="chart-threshold" x1="56" y1={chart.threshold_y} x2="1180" y2={chart.threshold_y} />
        <text class="chart-label chart-threshold-label" x="1180" y={Math.max(12, chart.threshold_y - 4)} text-anchor="end">
          threshold {chart.threshold_label}
        </text>
        {chart.has_data ? (
          <>
            <polyline class="chart-host" points={chart.points} />
            {chart.dots.map((pt, i) => (
              <circle key={i} class="chart-dot" cx={pt.x} cy={pt.y} r="6">
                <title>{`${pt.time} · ${pt.value}${chart.unit}`}</title>
              </circle>
            ))}
          </>
        ) : (
          <text class="chart-label" x="600" y="108" text-anchor="middle">
            No samples yet — the minute collector fills this in.
          </text>
        )}
      </svg>
      <p class="sub chart-legend">
        <span class="legend-item"><span class="legend-swatch legend-host" aria-hidden="true" /> {hostName}</span>
        {chart.fleet_points && (
          <span class="legend-item"><span class="legend-swatch legend-fleet" aria-hidden="true" /> Fleet average</span>
        )}
        <span class="legend-item"><span class="legend-swatch legend-threshold" aria-hidden="true" /> Threshold {chart.threshold_label}</span>
      </p>
      {chart.table_rows.length > 0 && (
        <details class="att-dismissed">
          <summary>Chart data ({label} · {range})</summary>
          <div class="table-wrap">
            <table class="table">
              <thead>
                <tr><th>Time</th><th class="num">{label}{chart.unit}</th></tr>
              </thead>
              <tbody>
                {chart.table_rows.map((r, i) => (
                  <tr key={i}>
                    <td>{r.time}</td>
                    <td class="num">{r.value}{chart.unit}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </div>
  );
}

function History({ device, pc, dim, tick }: { device: Device; pc: boolean; dim: boolean; tick?: number }) {
  const [metric, setMetric] = useState<string>("cpu");
  const [range, setRange] = useState<string>("24h");
  const [chart, setChart] = useState<ChartData | null>(null);
  const [chartErr, setChartErr] = useState("");

  const lastChartFetch = useRef(0);
  const fetchChart = () => {
    let stop = false;
    lastChartFetch.current = Date.now();
    read<{ chart: ChartData }>("machines.chart", {
      host_id: device.host_id,
      range_key: range,
      metric,
    }).then(
      (r) => !stop && (setChart(r.chart), setChartErr("")),
      (e) => !stop && setChartErr(errMessage(e)),
    );
    return () => void (stop = true);
  };
  // Reload chart on metric/range change (always) ...
  useEffect(() => {
    const cleanup = fetchChart();
    return cleanup;
  }, [device.host_id, metric, range]);
  // ... and on a fresh live sample, but throttled and skipped for long ranges.
  useEffect(() => {
    if (!tick) return;
    if (range === "7d") return;
    if (Date.now() - lastChartFetch.current < 30000) return;
    const cleanup = fetchChart();
    return cleanup;
  }, [tick]);

  return (
    <section class="mh-section" aria-label={RANGE_TITLE[range]}>
      <h2 class="ph-section">{RANGE_TITLE[range]}</h2>
      <div class="toolbar">
        <div class="seg" role="group" aria-label="Metric">
          {METRICS.filter(([k]) => !pc || k !== "load").map(([k, label]) => (
            <button key={k} type="button" aria-pressed={metric === k} onClick={() => setMetric(k)}>
              {label}
            </button>
          ))}
        </div>
        <div class="seg" role="group" aria-label="Time range">
          {RANGES.filter(([k]) => !pc || k !== "1h").map(([k, label]) => (
            <button key={k} type="button" aria-pressed={range === k} onClick={() => setRange(k)}>
              {label}
            </button>
          ))}
        </div>
      </div>
      {chartErr && <p class="error" role="alert">{chartErr}</p>}
      {!chart && !chartErr && <p class="muted">Loading chart…</p>}
      {chart && <MetricChart chart={chart} hostName={device.name} range={range} dim={dim} />}
    </section>
  );
}

function driveFacts(d: Drive) {
  const years = d.hours ? d.hours / 8766 : 0;
  return [
    `${d.kind} · ${bytes(d.size)}`,
    d.temp ? `${d.temp} °C` : "",
    years >= 1 ? `on for ${years.toFixed(1)} years` : d.hours ? `on for ${Math.round(d.hours / 24)} days` : "",
    d.life !== undefined ? `${d.life}% of its life left` : "",
    d.asleep ? "asleep, last reading" : "",
  ]
    .filter(Boolean)
    .join(" · ");
}

function Figure({ label, text, value, sub, tone = "" }: { label: string; text: string; value: number | null; sub?: string; tone?: string }) {
  return (
    <div class="mh-figure">
      <span class="mh-line"><span class="muted">{label}</span><b class={tone === "warn" || tone === "bad" ? `mh-${tone}` : ""}>{text}</b></span>
      {value !== null && <progress max={100} value={Math.max(0, Math.min(100, value))} aria-label={`${label}: ${text}`} />}
      {sub && <span class="sub">{sub}</span>}
    </div>
  );
}

function Programs({ programs }: { programs: Program[] }) {
  const [by, setBy] = useState<By>("cpu");
  const [all, setAll] = useState(false);
  const order = useRef<string[]>([]);
  const rows = steadyOrder(programs, by, order.current);
  order.current = rows.map((p) => p.key);
  const apps = rows.some((p) => p.app);
  const head = (key: By, label: string) => (
    <th class="num" aria-sort={by === key ? "descending" : undefined}>
      <button type="button" class="mh-sort" aria-pressed={by === key} title={`Order by ${label}`} onClick={() => ((order.current = []), setBy(key))}>{label}</button>
    </th>
  );
  return (
    <section class="mh-section" aria-label="Busiest programs">
      <h2 class="ph-section">Busiest programs</h2>
      <table class="table mh-programs">
        <thead><tr><th>Name</th>{apps && <th>Container</th>}{head("cpu", "CPU")}{head("mem", "Memory")}</tr></thead>
        <tbody>
          {(all ? rows : rows.slice(0, 5)).map((p) => (
            <tr key={p.key}>
              <td title={p.name}>{p.name}</td>
              {apps && <td title={p.app}>{p.app}</td>}
              <td class="num">{p.cpu.toFixed(1)}%</td>
              <td class="num">{bytes(p.mem)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {rows.length > 5 && <button type="button" class="btn-link" aria-expanded={all} onClick={() => setAll(!all)}>{all ? "Show fewer" : "Show all"}</button>}
    </section>
  );
}

export function DeviceHealthTab({
  device,
  health,
  reload,
  windowsPc = false,
}: {
  device: Device;
  health: DeviceHealth | null;
  reload: () => void;
  windowsPc?: boolean;
}) {
  const pc = windowsPc || isWindowsPc(device);
  const [busyKey, setBusyKey] = useState("");
  const [ackErr, setAckErr] = useState("");
  const [ackNote, setAckNote] = useState("");
  const smart = useAction();

  const live = useLiveMetrics(device.host_id);
  const dim = device.state.key === "down" || device.state.key === "stale" || device.state.key === "waiting";
  const { alerts } = useAlerts();
  const host = alerts?.hosts.find((h) => h.id === device.host_id);

  async function ackAlert(key: string) {
    setBusyKey(key);
    setAckErr("");
    setAckNote("");
    try {
      await op("machines.ack", { host_id: device.host_id, key });
      await load();
      reload();
      setAckNote("Alert acknowledged.");
    } catch (e) {
      setAckErr(errMessage(e));
    } finally {
      setBusyKey("");
    }
  }

  const install = () =>
    smart
      .run(() => op("patching.drives_setup", { host_id: device.host_id }), () => "Installed. The drives are read about every half hour.")
      .then(reload);

  const now = readMachine(device, health, live?.payload);
  const attention = problems(device, health, now, host?.rules);
  const services = serviceSummary(now.services);
  const drives = health?.drives;
  const real = drives?.drives.filter((d) => d.kind !== "virtual") ?? [];
  const diskWarn = limit(host?.rules, "disk_warn");
  const loadMax = loadLimit(host?.rules, now.vcpus);
  const files = filesHref(device);

  const problem = (p: Problem) => (
    <div class={`mh-problem ${p.tone}`} key={p.id}>
      <h3>{p.title}</h3>
      {p.value && <p class="mh-value">{p.value}</p>}
      {p.since && <p class="muted">{p.since}</p>}
      {p.lines?.map((x) => <p key={x}>{x}</p>)}
      {!!p.causes?.length && (
        <ul class="mh-causes" aria-label="Using it now">
          {p.causes.map((c) => (
            <li key={c.key}>
              <span class="mh-line"><span>{c.label}</span><b>{c.text}</b></span>
              <progress max={100} value={c.share} aria-hidden="true" />
            </li>
          ))}
        </ul>
      )}
      {p.note && <p>{p.note}</p>}
      {p.mounts?.map((m) => <p key={m.mount}>{m.mount}: {m.free}</p>)}
      {p.mounts && files && <p><a href={files}>Open this machine's Files</a></p>}
      {p.ack && (
        <div class="toolbar">
          <button type="button" class="btn secondary" disabled={busyKey === p.ack} onClick={() => void ackAlert(p.ack!)}>
            {busyKey === p.ack ? "Working…" : "Acknowledge"}
          </button>
          <span class="sub">Stays quiet until it is over</span>
        </div>
      )}
      {p.install && (
        <Confirm
          label={smart.busy ? "Installing…" : "Install"}
          title={`Install smartmontools on ${device.name}?`}
          confirmLabel="Install"
          busy={smart.busy}
          onConfirm={install}
        >
          <p>It is a small package from the system's own package source. Nothing restarts.</p>
        </Confirm>
      )}
    </div>
  );

  return (
    <div class="mh">
      <Status error={ackErr} note={ackNote} />
      <Status error={smart.error} note={smart.note} />
      {!health && <p class="muted">No health sample yet. The first one arrives within a minute.</p>}
      {attention.length > 0 && (
        <section class="mh-section" aria-label="What needs attention">
          <h2 class="ph-section">What needs attention</h2>
          {attention.map(problem)}
        </section>
      )}

      <section class={`mh-section${dim ? " dim" : ""}`} aria-label="Now">
        <h2 class="ph-section">Now</h2>
        <div class="mh-now">
          <Figure label="CPU" text={now.cpu === null ? "No sample" : `${Math.round(now.cpu)}%`} value={now.cpu} tone={device.metrics?.cpu.tone} />
          <Figure
            label="Memory"
            text={now.mem === null ? "No sample" : `${Math.round(now.mem)}%`}
            value={now.mem}
            tone={device.metrics?.mem.tone}
            sub={now.memTotal ? `${bytes(now.memUsed)} of ${bytes(now.memTotal)}` : ""}
          />
          <Figure label="Disk" text={now.disk === null ? "No sample" : `${Math.round(now.disk)}% full`} value={now.disk} tone={device.metrics?.disk.tone} />
          {!pc && now.load && (
            <Figure
              label="Load"
              text={now.load.one.toFixed(2)}
              value={now.vcpus ? (now.load.one / now.vcpus) * 100 : null}
              tone={loadMax !== null && now.load.one >= loadMax ? "warn" : ""}
              sub={`${now.load.five.toFixed(2)} over 5 min, ${now.load.fifteen.toFixed(2)} over 15`}
            />
          )}
        </div>
        {!!health?.sampled && !live && <p class="sub">Sampled {ago(health.sampled)}.</p>}
      </section>

      {now.programs.length > 0 && <Programs programs={now.programs} />}

      <History device={device} pc={pc} dim={dim} tick={live?.ts} />

      {!!(now.disks.length || drives?.drives.length || drives?.pools.length) && (
        <section class="mh-section" aria-label="Disk space and drives">
          <h2 class="ph-section">Disk space and drives</h2>
          {now.disks.map((m) => (
            <div class={diskWarn !== null && m.pct >= diskWarn ? "over" : ""} key={m.mount}>
              <span class="mh-line"><span title={m.device}>{m.mount}</span><span>{bytes(m.used)} of {bytes(m.total)}, {Math.round(m.pct)}%</span></span>
              <progress max={100} value={m.pct} aria-label={`${m.mount}: ${Math.round(m.pct)}% full`} />
            </div>
          ))}
          {drives?.pools.map((p) => (
            <details key={p.name}>
              <summary><span class="mh-line"><span>{p.name}</span><span class={p.tone === "ok" ? "muted" : `mh-${p.tone}`}>{WORD[p.tone]}</span></span></summary>
              <p class="sub">{p.type} · {p.detail}</p>
            </details>
          ))}
          {real.map((d) => (
            <details key={d.dev}>
              <summary><span class="mh-line"><span>{d.model || d.dev}</span><span class={d.tone === "warn" || d.tone === "bad" ? `mh-${d.tone}` : "muted"}>{WORD[d.tone]}</span></span></summary>
              <p class="sub">{d.dev} · {driveFacts(d)}</p>
              {d.problems.map((x) => <p class="sub mh-warn" key={x}>{sentence(x)}</p>)}
              {d.note && <p class="sub">{d.note}</p>}
              {!!health?.drives_at && <p class="sub">Read {ago(health.drives_at)}.{drives?.tool ? " OpsDesk warns you when a drive reports a new problem." : ""}</p>}
            </details>
          ))}
          {!!drives?.drives.length && !real.length && !drives.pools.length && (
            <p class="muted">This is a virtual machine. The health of its drives is read on the machine it runs on.</p>
          )}
        </section>
      )}

      {!pc && now.services.length > 0 && (
        <section class="mh-section" aria-label="Services">
          <h2 class="ph-section">Services</h2>
          {services.failed.length > 0 && <p class="mh-bad">Failed: {services.failed.join(", ")}</p>}
          <details>
            <summary>{services.line}</summary>
            <ul class="list">
              {services.list.map((s) => (
                <li class="row static" key={s.name}>
                  <strong>{s.name}</strong>
                  <span class={s.state === "failed" ? "mh-bad" : "muted"}>{stateWord(s.state)}</span>
                </li>
              ))}
            </ul>
          </details>
        </section>
      )}

      <DeviceAlertRules hostId={device.host_id} />
    </div>
  );
}
