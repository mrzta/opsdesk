// The first tab of a device page: what matters about this one device on one screen. Every panel is a
// short version of a tab and links to it. Same store and detail record as the tabs, nothing fetched twice.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { type DeviceDetail, useClientRate, useLiveMetrics } from "../../device-store";
import { ago, bytes, rate } from "../../format";
import { useTimeline } from "../../store";
import { isWindowsPc, type Device, type Metric, type Tone } from "../../types";
import { St } from "../dash/bits";
import { Meter } from "../state";
import { readLinks, type Links } from "../network/exits";
import { HIST_RANGES, TrafficChart, type ClientHistory } from "./vpn-chart";
import { openConnectAppWindow } from "../settings/security-apps";
import { serverHref } from "../updates/common";
import { WindowsUpdatesPanel } from "../updates/windows-panel";
import { failText } from "../../crash";

type Chart = {
  metric: string;
  points: string;
  threshold_y: number;
  threshold_label: string;
  dots: { x: number; value: number; time: string }[];
  labels: { text: string }[];
  unit: string;
  has_data: boolean;
};
const CHARTS = [["cpu", "CPU"], ["mem", "Memory"], ["disk", "Disk"], ["load", "Load"]] as const;
const serviceTone = (s: string): Tone => (s === "active" ? "ok" : s === "failed" ? "bad" : "idle");

function Vital({ label, m }: { label: string; m: Metric | undefined }) {
  return (
    <li>
      <div class={m && (m.tone === "warn" || m.tone === "bad") ? `${m.tone} tone-${m.tone}` : ""}>
        <small>{label}</small>
        <strong>{m ? m.label : "—"}</strong>
        {m && !label.startsWith("Load") && <Meter pct={m.value} />}
      </div>
    </li>
  );
}

function Figure({ k, v, sub }: { k: string; v: string; sub: string }) {
  return (
    <li>
      <div>
        <small>{k}</small>
        <strong>{v}</strong>
        <small>{sub}</small>
      </div>
    </li>
  );
}

function Fact({ k, v, num }: { k: string; v: string; num?: boolean }) {
  return (
    <div class="fact">
      <span>{k}</span>
      <span class={num ? "num" : ""}>{v}</span>
    </div>
  );
}

/** One metric over 24 hours: the area, its limit as a dashed line, and the value under the pointer. */
function DayChart({ c, label, now }: { c: Chart; label: string; now?: Metric }) {
  const pts = c.points.split(" ").filter(Boolean);
  const first = pts[0]?.split(",")[0];
  const last = pts[pts.length - 1]?.split(",")[0];
  const w = c.dots.length > 1 ? c.dots[1].x - c.dots[0].x : 20;
  return (
    <figure class="day">
      <figcaption>
        <strong>{label}</strong>
        <span class={`num ${now?.tone === "warn" || now?.tone === "bad" ? now.tone : ""}`}>{now?.label ?? "—"}</span>
        <span class="s">limit {c.threshold_label}</span>
      </figcaption>
      {c.has_data ? (
        <>
          <svg viewBox="56 10 1124 176" preserveAspectRatio="none" role="img" aria-label={`${label} over 24 hours, now ${now?.label ?? "unknown"}, limit ${c.threshold_label}`}>
            <polygon class="day-area" points={`${first},184 ${c.points} ${last},184`} />
            <polyline class="day-line" points={c.points} />
            <line class="day-limit" x1="56" x2="1180" y1={c.threshold_y} y2={c.threshold_y} />
            {c.dots.map((d) => (
              <rect key={d.x} class="day-hit" x={d.x - w / 2} y="10" width={w} height="176">
                <title>{`${d.time} · ${d.value}${c.unit}`}</title>
              </rect>
            ))}
          </svg>
          <p class="day-x num">
            <span>{c.labels[0]?.text}</span>
            <span>{c.labels[c.labels.length - 1]?.text}</span>
          </p>
        </>
      ) : (
        <p class="s">No samples yet.</p>
      )}
    </figure>
  );
}

function LastDay({ d, base }: { d: Device; base: string }) {
  const [charts, setCharts] = useState<Record<string, Chart>>({});
  const [err, setErr] = useState("");
  const slot = Math.floor((d.facts.sampled ?? 0) / 300); // a new point every five minutes
  useEffect(() => {
    let stop = false;
    void Promise.all(CHARTS.map(([metric]) => read<{ chart: Chart }>("machines.chart", { host_id: d.host_id, range_key: "24h", metric }))).then(
      (all) => !stop && (setCharts(Object.fromEntries(all.map((r) => [r.chart.metric, r.chart]))), setErr("")),
      (e) => !stop && setErr(failText(e)),
    );
    return () => void (stop = true);
  }, [d.host_id, slot]);
  return (
    <section class="pn" aria-label="Last 24 hours">
      <div class="pn-h">
        <h2 class="ph-section">Last 24 hours</h2>
        <a class="more" href={`${base}/health`}>Health →</a>
      </div>
      {err && <p class="error" role="alert">{err}</p>}
      <div class="days">
        {CHARTS.map(([k, label]) => charts[k] && !(k === "load" && isWindowsPc(d)) && <DayChart key={k} c={charts[k]} label={label} now={d.metrics?.[k]} />)}
      </div>
    </section>
  );
}

function UpdatesPanel({ d, detail }: { d: Device; detail: DeviceDetail | null }) {
  const u = d.updates!;
  const rows = [...(detail?.updates?.pending.packages ?? [])].sort((a, b) => Number(!!b.security) - Number(!!a.security));
  const word = !u.checked ? "Not checked yet" : u.pending ? `${u.pending} waiting${u.security ? `, ${u.security} security` : ""}` : "Up to date";
  return (
    <section class="pn" aria-label="Updates">
      <div class="pn-h">
        <h2 class="ph-section">Updates</h2>
        <St tone={!u.checked ? "idle" : u.security ? "bad" : u.pending || !u.ok ? "warn" : "ok"}>{word}</St>
        <a class={u.pending ? "bt go" : "bt"} href={serverHref(d.id)}>{u.pending ? "Review and install" : "Manage"}</a>
      </div>
      {rows.length > 0 && (
        <div class="tw">
          <table>
            <thead><tr><th>Package</th><th>Installed</th><th>New</th><th>Kind</th></tr></thead>
            <tbody>
              {rows.slice(0, 6).map((p) => (
                <tr key={p.name}>
                  <td><strong>{p.name}</strong></td>
                  <td class="num s">{p.current || "—"}</td>
                  <td class="num">{p.new || "—"}</td>
                  <td>{p.security ? <St tone="warn">Security</St> : <span class="s">Update</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length > 6 && <p class="s err inline"><a href={serverHref(d.id)}>{rows.length - 6} more</a></p>}
        </div>
      )}
      <div class="facts cols">
        <Fact k="Restart" v={u.reboot ? "Needed" : "Not needed"} />
        <Fact k="Checked" v={`${ago(u.checked)}${u.ok ? "" : ", the check failed"}`} />
        <Fact k="Last installed" v={detail?.updates?.compliance.last_applied ? ago(detail.updates.compliance.last_applied) : "—"} />
        <Fact k="Schedule" v={detail?.updates?.policy.name || "—"} />
      </div>
    </section>
  );
}

function Running({ d, detail, base, windowsPc = false }: { d: Device; detail: DeviceDetail | null; base: string; windowsPc?: boolean }) {
  const live = useLiveMetrics(d.host_id)?.payload;
  const services = (live?.services ?? detail?.health?.services ?? []).map((s) => ({ name: String(s.name ?? ""), state: String(s.state || "unknown") }));
  const procs = live?.processes ?? detail?.health?.processes ?? [];
  const pc = windowsPc || isWindowsPc(d);
  if (pc) {
    if (!procs.length) return null;
    return (
      <section class="pn" aria-label="Busiest programs">
        <div class="pn-h">
          <h2 class="ph-section">Busiest programs</h2>
          <a class="more" href={`${base}/health`}>Health →</a>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Program</th><th class="r">CPU</th><th class="r">Memory</th></tr></thead>
            <tbody>
              {procs.slice(0, 6).map((p) => (
                <tr key={p.name}><td><strong>{p.name}</strong></td><td class="num r">{Number(p.cpu ?? 0).toFixed(1)}%</td><td class="num r">{bytes(Number(p.mem ?? 0))}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    );
  }
  if (!services.length && !procs.length) return null;
  return (
    <section class="pn" aria-label="Running on it">
      <div class="pn-h">
        <h2 class="ph-section">Running on it</h2>
        <a class="more" href={`${base}/health`}>Health →</a>
      </div>
      <div class="halves">
        <table>
          <thead><tr><th>Service</th><th>State</th></tr></thead>
          <tbody>
            {services.slice(0, 6).map((s) => (
              <tr key={s.name}><td><strong>{s.name}</strong></td><td><St tone={serviceTone(s.state)}>{s.state === "active" ? "Running" : s.state.replace(/_/g, " ")}</St></td></tr>
            ))}
          </tbody>
        </table>
        <table>
          <thead><tr><th>Busiest processes</th><th class="r">CPU</th><th class="r">Memory</th></tr></thead>
          <tbody>
            {procs.slice(0, 6).map((p) => (
              <tr key={p.name}><td><strong>{p.name}</strong></td><td class="num r">{Number(p.cpu ?? 0).toFixed(1)}%</td><td class="num r">{bytes(Number(p.mem ?? 0))}</td></tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function DataUsedPanel({ d, detail }: { d: Device; detail: DeviceDetail | null }) {
  const [range, setRange] = useState("24h");
  const [hist, setHist] = useState<ClientHistory | null>(null);
  const [todayHist, setTodayHist] = useState<ClientHistory | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    if (!d.vpn) return;
    let stop = false;
    read<ClientHistory>("activity.client_history", { name: d.vpn.name, range_key: "24h" }).then(
      (r) => !stop && setTodayHist(r),
      () => !stop && setTodayHist(null),
    );
    return () => void (stop = true);
  }, [d.vpn?.name]);
  useEffect(() => {
    if (!d.vpn) return;
    let stop = false;
    read<ClientHistory>("activity.client_history", { name: d.vpn.name, range_key: range }).then(
      (r) => !stop && (setHist(r), setError("")),
      (e) => !stop && setError(failText(e)),
    );
    return () => void (stop = true);
  }, [d.vpn?.name, range]);
  const today = todayHist?.points.reduce((n, p) => n + p.rx + p.tx, 0) ?? 0;
  const month = detail?.vpn?.usage.month_total ?? 0;
  return (
    <section class="pn device-data" aria-label="Data used">
      <div class="pn-h">
        <h2 class="ph-section">Data used</h2>
        <div class="seg" role="group" aria-label="Traffic range">
          {HIST_RANGES.filter(([k]) => k === "24h" || k === "30d" || (isWindowsPc(d) && k === "7d")).map(([k, label]) => (
            <button key={k} type="button" aria-pressed={range === k} onClick={() => setRange(k)}>{label}</button>
          ))}
        </div>
      </div>
      <div class="device-data-totals">
        <div><small>Last 24 hours</small><strong>{todayHist ? bytes(today) : "—"}</strong></div>
        <div><small>This month</small><strong>{detail?.vpn ? bytes(month) : "—"}</strong></div>
      </div>
      {error && <p class="error" role="alert">{error}</p>}
      {!hist && !error && <p class="muted device-data-empty">Loading traffic history…</p>}
      {hist && !hist.has_data && <p class="muted device-data-empty">No traffic history recorded yet.</p>}
      {hist && hist.has_data && (
        <div class="device-data-chart">
          <TrafficChart hist={hist} name={d.name} />
        </div>
      )}
    </section>
  );
}

function RecentActivityPanel({ d }: { d: Device }) {
  const { data, error } = useTimeline({ device: d.id, category: "all", limit: 6 });
  const events = data?.events.slice(0, 6) ?? [];
  return (
    <section class="pn" aria-label="Recent activity">
      <div class="pn-h">
        <h2 class="ph-section">Recent activity</h2>
        <a class="more" href={`/app/activity?device=${encodeURIComponent(d.id)}`}>Activity →</a>
      </div>
      {error && <p class="error" role="alert">{error}</p>}
      {!data && !error && <p class="muted device-activity-empty">Loading recent activity…</p>}
      {data && events.length === 0 && <p class="muted device-activity-empty">No recent activity recorded.</p>}
      {events.length > 0 && (
        <ul class="rows device-activity">
          {events.map((ev) => (
            <li key={ev.id}>
              <span class="two">
                <strong>{ev.label}</strong>
                {ev.detail && <small>{ev.detail}</small>}
              </span>
              <small class="device-activity-ago">{ago(ev.ts)}</small>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function About({ d, detail }: { d: Device; detail: DeviceDetail | null }) {
  const h = detail?.updates?.hostinfo;
  const user = detail?.updates?.host.ssh_user;
  return (
    <section class="pn" aria-label="About this machine">
      <div class="pn-h"><h2 class="ph-section">About this machine</h2></div>
      <div class="facts">
        <Fact k="Address" v={d.this_server ? "This server" : d.address || "—"} num={!d.this_server} />
        <Fact k="Managed" v={d.host_id === "local" ? "Directly, OpsDesk runs here" : user ? `Over SSH as ${user}` : "Over SSH"} />
        <Fact k="System" v={d.facts.os || "—"} />
        {h?.kernel_running && <Fact k="Kernel" v={h.kernel_running} num />}
        {!!h?.booted_at && <Fact k="Running for" v={ago(h.booted_at).replace(" ago", "")} />}
        <Fact k="Processors" v={d.facts.vcpus ? String(d.facts.vcpus) : "—"} num />
        <Fact k="Memory" v={d.facts.ram_total ? bytes(d.facts.ram_total) : "—"} num />
      </div>
    </section>
  );
}

function VpnPanel({ d, detail, base }: { d: Device; detail: DeviceDetail | null; base: string }) {
  const v = d.vpn!;
  const x = detail?.vpn;
  const [links, setLinks] = useState<Links | null>(null);
  useEffect(() => {
    let stop = false;
    readLinks().then(
      (r) => !stop && setLinks(r),
      () => !stop && setLinks(null),
    );
    return () => void (stop = true);
  }, [v.name]);
  const exitName = links?.exits[v.name] ?? "";
  const exitNode = links?.nodes.find((n) => n.name === exitName);
  const exitInUse = exitName && exitNode && !exitNode.lost && !links?.home.includes(v.name) ? exitName : "None";
  return (
    <section class="pn" aria-label="VPN and QR code">
      <div class="pn-h">
        <h2 class="ph-section">VPN and QR code</h2>
        <a class="bt" href={`${base}/vpn`}>Manage</a>
      </div>
      <div class="facts">
        <Fact k="Profile" v={`${v.name}${v.enabled ? "" : ", turned off"}`} />
        <Fact k="Address" v={v.ip} num />
        <Fact k="Last handshake" v={v.handshake ? ago(v.handshake) : "Never"} />
        <Fact k="Exit node" v={links ? exitInUse : "—"} />
        {(x?.place_label || v.endpoint) && <Fact k="Connects from" v={x?.place_label || v.endpoint} />}
        {x && <Fact k="Sends through the VPN" v={x.tunnel === "full" ? "Everything" : "Only your network"} />}
        {x?.lan_exists && <Fact k="Reaches the LAN" v={x.on_lan ? "Yes, it is on it" : x.lan_access || x.tunnel === "full" ? "Yes" : "No"} />}
        {x && <Fact k="DNS" v={x.dns.label || "—"} />}
        {x && <Fact k="Access ends" v={x.expiry.state === "none" ? "Never" : x.expiry.label} />}
      </div>
    </section>
  );
}

function ManagePcCard({ d }: { d: Device }) {
  const canOffer = d.vpn && ["desktop", "laptop", "other"].includes(d.type);
  if (!canOffer) return null;
  return (
    <section class="pn device-manage-card" aria-label="Manage this PC">
      <div class="pn-h"><h2 class="ph-section">Manage this PC</h2></div>
      <ol class="device-manage-steps">
        <li>Make a token for this device: choose <strong>Manage a Windows PC</strong>.</li>
        <li>Paste the token in the OpsDesk app.</li>
        <li>Switch on <strong>Let OpsDesk manage this PC</strong>.</li>
      </ol>
      <button
        type="button"
        class="btn"
        onClick={() => void openConnectAppWindow({ initialDevice: d.vpn!.name, initialScope: "manage" })}
      >Manage this PC</button>
    </section>
  );
}

export function DeviceOverviewTab({
  device: d,
  detail,
  base,
  dim,
  windowsPc = false,
  reload,
}: {
  device: Device;
  detail: DeviceDetail | null;
  base: string;
  dim: boolean;
  windowsPc?: boolean;
  reload?: () => void;
}) {
  const speed = useClientRate(d.vpn?.name ?? "");
  const x = detail?.vpn;
  const pc = windowsPc || isWindowsPc(d);
  const winUpdates = detail?.windows_updates ?? null;
  return (
    <div class="span overview">
      {d.managed ? (
        <ul class={dim ? "vs v4 dim" : "vs v4"} aria-label="Health now">
          <Vital label="CPU" m={d.metrics?.cpu} />
          <Vital label="Memory" m={d.metrics?.mem} />
          <Vital label={`Disk ${d.metrics?.disk.mount ?? "/"}`} m={d.metrics?.disk} />
          {pc ? (
            <Figure k="Data this month" v={x ? bytes(x.usage.month_total) : "—"} sub="over the VPN" />
          ) : (
            <Vital label="Load (1 min)" m={d.metrics?.load} />
          )}
        </ul>
      ) : (
        <ul class="vs v4" aria-label="VPN use">
          <Figure k="Download now" v={speed ? rate(speed[1]) : "—"} sub="To this device" />
          <Figure k="Upload now" v={speed ? rate(speed[0]) : "—"} sub="From this device" />
          <Figure k="Data this month" v={x ? bytes(x.usage.month_total) : "—"} sub={x?.usage.cap_bytes ? `of ${bytes(x.usage.cap_bytes)}` : "No limit set"} />
          <Figure k="DNS lookups" v={x ? x.dns.queries.toLocaleString() : "—"} sub={x ? `${x.dns.blocked.toLocaleString()} blocked` : ""} />
        </ul>
      )}
      {d.state.key === "waiting" && <p class="muted">The first sample arrives within a minute; this page updates by itself.</p>}
      <div class="grid12">
        <div class="w8 col">
          {d.managed && <LastDay d={d} base={base} />}
          {d.updates && !pc && <UpdatesPanel d={d} detail={detail} />}
          {pc && winUpdates && (
            <section class="pn" aria-label="Windows updates">
              <div class="pn-h">
                <h2 class="ph-section">Windows updates</h2>
                <a class="more" href="/app/updates">All updates →</a>
              </div>
              <WindowsUpdatesPanel
                server={winUpdates}
                device={d}
                onActed={reload}
                openHref=""
                showHeading={false}
              />
            </section>
          )}
          {d.managed && <Running d={d} detail={detail} base={base} windowsPc={pc} />}
          {d.vpn && (pc || !d.managed) && <DataUsedPanel d={d} detail={detail} />}
          {d.vpn && !d.managed && <RecentActivityPanel d={d} />}
          {!d.managed && <ManagePcCard d={d} />}
        </div>
        <div class="w4 col">
          {d.managed && !pc && <About d={d} detail={detail} />}
          {d.vpn && <VpnPanel d={d} detail={detail} base={base} />}
          {d.vpn && pc && <RecentActivityPanel d={d} />}
        </div>
      </div>
    </div>
  );
}
