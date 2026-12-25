// Health and drives, one page read from top to bottom: what needs attention and why, the figures now, the busiest
// programs, history, disks and drives, services and the alert rules.
import { useEffect, useRef, useState } from "preact/hooks";
import { read } from "../../../src/api";
import { useLiveMetrics, type Drive } from "../../../src/device-store";
import { ago, bytes } from "../../../src/format";
import { load, useAlerts } from "../../../src/store";
import { isWindowsPc } from "../../../src/types";
import {
  DRIVE_WORD as WORD, limit, loadLimit, problems, RANGE_TITLE, readMachine, sentence, serviceSummary, stateWord, steadyOrder,
  type By, type Problem, type Program,
} from "../../../src/views/device/health-model";
import { goMachine } from "../../nav";
import { canFiles } from "../../panes/source";
import { errText, Meter } from "../../pieces";
import { Btn, confirmAsk, Facts, op, Said, Table, useAct } from "./parts";
import { AlertRules } from "./rules";
import type { SectionProps } from "./types";

type Chart = {
  threshold_y: number;
  threshold_label: string;
  points: string;
  fleet_points: string;
  dots: { x: number; value: number; time: string }[];
  labels: { text: string }[];
  table_rows: { time: string; value: number }[];
  unit: string;
  has_data: boolean;
};
const METRICS = [["cpu", "CPU"], ["mem", "Memory"], ["disk", "Disk"], ["load", "Load"]] as const;
const RANGES = [["1h", "1 h"], ["24h", "24 h"], ["7d", "7 d"]] as const;

function History({ hostId, pc, name, tick }: { hostId: string; pc: boolean; name: string; tick?: number }) {
  const [metric, setMetric] = useState("cpu");
  const [range, setRange] = useState("24h");
  const [chart, setChart] = useState<Chart | null>(null);
  const [picked, setPicked] = useState<{ time: string; value: number } | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let stop = false;
    read<{ chart: Chart }>("machines.chart", { host_id: hostId, range_key: range, metric }).then(
      (r) => !stop && (setChart(r.chart), setPicked(null), setError("")),
      (e) => !stop && setError(errText(e)),
    );
    return () => void (stop = true);
  }, [hostId, metric, range, tick]);
  const width = chart && chart.dots.length > 1 ? chart.dots[1].x - chart.dots[0].x : 20;
  const label = METRICS.find(([k]) => k === metric)![1];
  function pickPoint(clientX: number, el: SVGSVGElement) {
    if (!matchMedia("(max-width: 600px), (hover: none) and (pointer: coarse) and (max-height: 600px)").matches || !chart?.dots.length) return;
    const r = el.getBoundingClientRect();
    if (!r.width) return;
    const x = 56 + ((clientX - r.left) / r.width) * (1180 - 56);
    let best = chart.dots[0];
    for (const d of chart.dots) if (Math.abs(d.x - x) < Math.abs(best.x - x)) best = d;
    setPicked({ time: best.time, value: best.value });
  }
  return (
    <section class="mh-section" aria-label={RANGE_TITLE[range]}>
      <h2 class="ph-section">{RANGE_TITLE[range]}</h2>
      <div class="mt-buttons">
        <select aria-label="What to show" value={metric} onChange={(e) => setMetric(e.currentTarget.value)}>
          {METRICS.filter(([k]) => !pc || k !== "load").map(([k, l]) => <option key={k} value={k}>{l}</option>)}
        </select>
        <select aria-label="Over" value={range} onChange={(e) => setRange(e.currentTarget.value)}>
          {RANGES.filter(([k]) => !pc || k !== "1h").map(([k, l]) => <option key={k} value={k}>{l}</option>)}
        </select>
      </div>
      {error && <p class="dk-err" role="alert">{error}</p>}
      {!chart && !error && <p class="dk-muted" role="status">Loading the chart…</p>}
      {chart && !chart.has_data && <p class="dk-muted">No samples yet. One is taken every minute.</p>}
      {chart?.has_data && (
        <>
          <svg class="mt-chart" viewBox="56 0 1124 190" preserveAspectRatio="none" role="img" aria-label={`${label} of ${name}, limit ${chart.threshold_label}`} onClick={(e) => pickPoint(e.clientX, e.currentTarget)}>
            {chart.fleet_points && <polyline class="mt-fleet" points={chart.fleet_points} />}
            <polyline points={chart.points} />
            <line x1="56" x2="1180" y1={chart.threshold_y} y2={chart.threshold_y} />
            {chart.dots.map((d, i) => (
              <rect key={i} class="mt-hit" x={d.x - width / 2} y="0" width={width} height="190">
                <title>{`${d.time}: ${d.value}${chart.unit}`}</title>
              </rect>
            ))}
          </svg>
          <p class="mt-axis"><span>{chart.labels[0]?.text}</span><span>{chart.labels[chart.labels.length - 1]?.text}</span></p>
          {picked && <p class="mt-picked" role="status">{`${picked.time}: ${picked.value}${chart.unit}`}</p>}
          <p class="dk-muted">Solid line: {name}. {chart.fleet_points ? "Dotted: average of all machines. " : ""}Dashed: limit {chart.threshold_label}.</p>
          <details>
            <summary>Numbers</summary>
            <Table head={["Time", `${label} ${chart.unit}`]} rows={chart.table_rows.map((r) => [r.time, `${r.value}${chart.unit}`])} />
          </details>
        </>
      )}
    </section>
  );
}

function driveFacts(d: Drive) {
  const years = d.hours ? d.hours / 8766 : 0;
  return [
    `${d.kind}, ${bytes(d.size)}`,
    d.temp ? `${d.temp} °C` : "",
    years >= 1 ? `on for ${years.toFixed(1)} years` : d.hours ? `on for ${Math.round(d.hours / 24)} days` : "",
    d.life !== undefined ? `${d.life}% of its life left` : "",
    d.asleep ? "asleep, last reading" : "",
  ].filter(Boolean).join(", ");
}

function Share({ value }: { value: number }) {
  return (
    <svg class="mh-bar" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true">
      <rect x="0" y="0" width={Math.max(0, Math.min(100, value))} height="6" />
    </svg>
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
    <th class="mh-num" aria-sort={by === key ? "descending" : undefined}>
      <button type="button" class="mh-sort" aria-pressed={by === key} title={`Order by ${label}`} onClick={() => ((order.current = []), setBy(key))}>{label}</button>
    </th>
  );
  return (
    <section class="mh-section" aria-label="Busiest programs">
      <h2 class="ph-section">Busiest programs</h2>
      <div class="mt-buttons mh-progsort" role="group" aria-label="Order busiest programs">
        <button type="button" class={`dk-btn${by === "cpu" ? " primary" : ""}`} aria-pressed={by === "cpu"} onClick={() => ((order.current = []), setBy("cpu"))}>CPU</button>
        <button type="button" class={`dk-btn${by === "mem" ? " primary" : ""}`} aria-pressed={by === "mem"} onClick={() => ((order.current = []), setBy("mem"))}>Memory</button>
      </div>
      <table class="mt-table">
        <thead><tr><th>Name</th>{apps && <th>Container</th>}{head("cpu", "CPU")}{head("mem", "Memory")}</tr></thead>
        <tbody>
          {(all ? rows : rows.slice(0, 5)).map((p) => (
            <tr key={p.key}>
              <td title={p.name}>{p.name}</td>
              {apps && <td title={p.app} data-label="Container">{p.app}</td>}
              <td class="mh-num" data-label="CPU">{p.cpu.toFixed(1)}%</td>
              <td class="mh-num" data-label="Memory">{bytes(p.mem)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {rows.length > 5 && <button type="button" class="dk-link" aria-expanded={all} onClick={() => setAll(!all)}>{all ? "Show fewer" : "Show all"}</button>}
    </section>
  );
}

export function Health({ device, detail, reload }: SectionProps) {
  const pc = isWindowsPc(device) || !!detail.health?.windows;
  const live = useLiveMetrics(device.host_id);
  const act = useAct(async () => {
    await load();
    reload();
  });
  const health = detail.health;
  const hostId = device.host_id;
  const { alerts } = useAlerts();
  const host = alerts?.hosts.find((h) => h.id === hostId);
  const now = readMachine(device, health, live?.payload);
  const attention = problems(device, health, now, host?.rules);
  const services = serviceSummary(now.services);
  const drives = health?.drives;
  const real = drives?.drives.filter((d) => d.kind !== "virtual") ?? [];
  const diskWarn = limit(host?.rules, "disk_warn");
  const loadMax = loadLimit(host?.rules, now.vcpus);
  const loadHigh = !!now.load && loadMax !== null && now.load.one >= loadMax;

  const ack = (key: string) => void act.run(() => op("machines.ack", { host_id: hostId, key }), "Alert acknowledged.");
  const install = () =>
    void confirmAsk(`Install smartmontools on ${device.name}?`, "It is a small package from the system's own package source. Nothing restarts.", "Install").then(
      (ok) => ok && act.run(() => op("patching.drives_setup", { host_id: hostId }), "Installed. The drives are read about every half hour."),
    );

  const problem = (p: Problem) => (
    <div class={`mh-problem ${p.tone}`} key={p.id}>
      <h4>{p.title}</h4>
      {p.value && <p class="mh-value">{p.value}</p>}
      {p.since && <p class="dk-muted">{p.since}</p>}
      {p.lines?.map((x) => <p key={x}>{x}</p>)}
      {!!p.causes?.length && (
        <ul class="mh-causes" aria-label="Using it now">
          {p.causes.map((c) => (
            <li key={c.key}>
              <span class="mh-line"><span>{c.label}</span><b>{c.text}</b></span>
              <Share value={c.share} />
            </li>
          ))}
        </ul>
      )}
      {p.note && <p>{p.note}</p>}
      {p.mounts?.map((m) => <p key={m.mount}>{m.mount}: {m.free}</p>)}
      {p.mounts && canFiles(device) && <button type="button" class="dk-link" onClick={() => goMachine(device.id, "files")}>Open this machine's Files</button>}
      {p.ack && (
        <div class="mt-buttons">
          <Btn disabled={act.busy} onClick={() => ack(p.ack!)}>Acknowledge</Btn>
          <span class="dk-muted">Stays quiet until it is over</span>
        </div>
      )}
      {p.install && <Btn kind="primary" disabled={act.busy} onClick={install}>Install</Btn>}
    </div>
  );

  return (
    <div class="mh">
      <Said act={act} />
      {!health && <p class="dk-muted">No health sample yet. The first one arrives within a minute.</p>}
      {act.busy && <p class="dk-muted" role="status">Working…</p>}
      {!!attention.length && (
        <section class="mh-section" aria-label="What needs attention">
          <h2 class="ph-section">What needs attention</h2>
          {attention.map(problem)}
        </section>
      )}

      <section class="mh-section" aria-label="Now">
        <h2 class="ph-section">Now</h2>
        <div class="dk-meters mh-now">
          <Meter label="CPU" value={now.cpu} tone={device.metrics?.cpu.tone ?? "idle"} />
          <div>
            <Meter label="Memory" value={now.mem} tone={device.metrics?.mem.tone ?? "idle"} />
            {!!now.memTotal && <small class="dk-muted">{bytes(now.memUsed)} of {bytes(now.memTotal)}</small>}
          </div>
          <Meter label="Disk" value={now.disk} tone={device.metrics?.disk.tone ?? "idle"} />
          {!pc && now.load && (
            <div>
              <Meter label="Load" value={now.vcpus ? (now.load.one / now.vcpus) * 100 : 0} shown={now.load.one.toFixed(2)} tone={loadHigh ? "warn" : "idle"} />
              <small class="dk-muted">{now.load.five.toFixed(2)} over 5 min, {now.load.fifteen.toFixed(2)} over 15</small>
            </div>
          )}
        </div>
        {!!health?.sampled && !live && <p class="dk-muted">Sampled {ago(health.sampled)}.</p>}
      </section>

      {!!now.programs.length && <Programs programs={now.programs} />}

      <History hostId={hostId} pc={pc} name={device.name} tick={live?.ts} />

      {!!(now.disks.length || drives?.drives.length || drives?.pools.length) && (
        <section class="mh-section" aria-label="Disk space and drives">
          <h2 class="ph-section">Disk space and drives</h2>
          {now.disks.map((m) => (
            <div class={`mh-disk${diskWarn !== null && m.pct >= diskWarn ? " over" : ""}`} key={m.mount}>
              <span class="mh-line"><span title={m.device}>{m.mount}</span><span>{bytes(m.used)} of {bytes(m.total)}, {Math.round(m.pct)}%</span></span>
              <Share value={m.pct} />
            </div>
          ))}
          {drives?.pools.map((p) => (
            <details key={p.name}>
              <summary><span class="mh-line"><span>{p.name}</span><span class={p.tone === "ok" ? "dk-muted" : `mt-${p.tone}`}>{WORD[p.tone]}</span></span></summary>
              <Facts rows={[["Kind", p.type], ["State", p.detail]]} />
            </details>
          ))}
          {real.map((d) => (
            <details key={d.dev}>
              <summary><span class="mh-line"><span>{d.model || d.dev}</span><span class={d.tone === "warn" || d.tone === "bad" ? `mt-${d.tone}` : "dk-muted"}>{WORD[d.tone]}</span></span></summary>
              <Facts rows={[["Drive", d.dev], ["About", driveFacts(d)], ["Note", d.note], ["Read", health?.drives_at ? ago(health.drives_at) : ""]]} />
              {d.problems.map((x) => <p class="mt-bad" key={x}>{sentence(x)}</p>)}
              {drives?.tool && <p class="dk-muted">OpsDesk warns you when a drive reports a new problem.</p>}
            </details>
          ))}
          {!!drives?.drives.length && !real.length && !drives.pools.length && (
            <p class="dk-muted">This is a virtual machine. The health of its drives is read on the machine it runs on.</p>
          )}
        </section>
      )}

      {!pc && !!now.services.length && (
        <section class="mh-section" aria-label="Services">
          <h2 class="ph-section">Services</h2>
          {!!services.failed.length && <p class="mt-bad">Failed: {services.failed.join(", ")}</p>}
          <details>
            <summary>{services.line}</summary>
            <Table head={["Service", "State"]} rows={services.list.map((s) => [s.name, <span class={s.state === "failed" ? "mt-bad" : ""}>{stateWord(s.state)}</span>])} />
          </details>
        </section>
      )}

      <details class="mh-rules">
        <summary>Alert rules and pause{host && host.paused_until > 0 ? " (paused)" : ""}</summary>
        <AlertRules hostId={hostId} />
      </details>
    </div>
  );
}
