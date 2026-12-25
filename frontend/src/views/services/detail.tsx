// One service: uptime over 24 hours to 90 days, how fast it answered, and every outage.
import "./apps.css";
import "../../../desktop/screens/devices/phone-machines.css";
import { Explain } from "../ask/explain";
import { useEffect, useRef, useState } from "preact/hooks";
import { read } from "../../api";
import { ago, dur } from "../../format";
import { navigate } from "../../router";
import { serverNow, useServices, useTick } from "../../store";
import type { Service } from "../../types";
import { Skeleton } from "../../ui";
import { PageHead } from "../../page-head";
import { dockerTabs } from "../docker/tabs";
import { St } from "../dash/bits";
import { Confirm, errMessage, op, Status, useAction } from "../network/common";
import { stamp } from "../settings/common";
import { IfItStops } from "../healing/card";
import { type Bar, Bars, pct } from "./bars";
import { CheckForm, isWeb, targetOf, webAddress } from "./form";

type History = {
  uptime: Record<"24h" | "7d" | "30d" | "90d", number | null>;
  days: [number, number | null][];
  times: [number, number | null, number][];
  outages: { started: number; ended: number; detail: string }[];
};
const H = 200;
const clock = (ts: number) => new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });

/** Answer times over a day: ten minutes per point, a gap where it did not answer. */
function Times({ times }: { times: History["times"] }) {
  const [at, setAt] = useState<number | null>(null);
  const box = useRef<SVGSVGElement>(null);
  // Drawn at about its real width, so the labels keep their size on a phone.
  const W = innerWidth < 700 ? 400 : 1200;
  const seen = times.filter((t) => t[1] != null).map((t) => t[1]!);
  if (seen.length < 2) return <p class="pad s">The chart starts once there are a few answers.</p>;
  const end = times[times.length - 1][0];
  const from = end - 86400 + 600;
  const top = Math.max(...seen) * 1.15 || 1;
  const x = (ts: number) => ((ts - from) / (end - from || 1)) * W;
  const y = (ms: number) => H - (ms / top) * (H - 12);
  const lines: string[] = [];
  let run: string[] = [];
  let before = 0;
  for (const [ts, ms] of times) {
    if (ms == null || (before && ts - before > 1500)) {
      if (run.length) lines.push(run.join(" "));
      run = [];
    }
    if (ms != null) run.push(`${x(ts).toFixed(1)},${y(ms).toFixed(1)}`);
    before = ts;
  }
  if (run.length) lines.push(run.join(" "));
  const point = at == null ? null : times.reduce((a, b) => (Math.abs(b[0] - at) < Math.abs(a[0] - at) ? b : a));
  const usual = [...seen].sort((a, b) => a - b)[Math.floor(seen.length / 2)];
  return (
    <div class="pb">
      <p class="s times-head" aria-live="off">
        {point ? <>{clock(point[0])}: <strong class="num">{point[1] == null ? "no answer" : `${point[1]} ms`}</strong></> : <>Usually <strong class="num">{usual} ms</strong>, at most {Math.max(...seen)} ms</>}
      </p>
      <svg
        class="dev-chart times"
        ref={box}
        viewBox={`0 0 ${W} ${H + 22}`}
        role="img"
        aria-label={`Answer times over the last day: usually ${usual} ms, at most ${Math.max(...seen)} ms`}
        onPointerMove={(e) => {
          const r = box.current!.getBoundingClientRect();
          setAt(from + ((e.clientX - r.left) / r.width) * (end - from));
        }}
        onPointerLeave={() => setAt(null)}
      >
        {[0.5, 1].map((f) => (
          <g key={f}>
            <line class="chart-grid" x1="0" x2={W} y1={y((top / 1.15) * f)} y2={y((top / 1.15) * f)} />
            <text class="chart-label" x="6" y={y((top / 1.15) * f) - 5}>{Math.round((top / 1.15) * f)} ms</text>
          </g>
        ))}
        {times.filter((t) => t[2] > 0).map((t) => <rect class="ub d" key={t[0]} x={Math.max(0, x(t[0]) - 4)} y="0" width="8" height={H} opacity="0.35" />)}
        {lines.map((l, i) => (l.includes(" ") ? <polyline class="chart-host" key={i} points={l} /> : <circle class="chart-one" key={i} cx={l.split(",")[0]} cy={l.split(",")[1]} r="4" />))}
        {point && <line class="chart-cross" x1={x(point[0])} x2={x(point[0])} y1="0" y2={H} />}
        {(W < 700 ? [0, 12, 24] : [0, 6, 12, 18, 24]).map((h) => (
          <text class="chart-label" key={h} x={(h / 24) * W} y={H + 18} text-anchor={h === 0 ? "start" : h === 24 ? "end" : "middle"}>{clock(from + h * 3600)}</text>
        ))}
      </svg>
    </div>
  );
}

const dayBar = ([ts, p]: [number, number | null]): Bar => ({
  word: p == null ? "-" : p >= 99.95 ? "u" : p >= 95 ? "p" : "d",
  title: `${new Date(ts * 1000).toLocaleDateString([], { day: "numeric", month: "short" })}: ${p == null ? "not measured" : `${pct(p)} up`}`,
});

/** `part`: shown inside its stack's page. */
export function ServiceView({ id, part = false }: { id: string; part?: boolean }) {
  const { services, loaded, error } = useServices();
  const s: Service | undefined = services.find((x) => x.id === id);
  const [h, setH] = useState<History | null>(null);
  const [err, setErr] = useState("");
  const [editing, setEditing] = useState(false);
  const act = useAction();
  useTick(15);
  useEffect(() => {
    if (!loaded || !s) return;
    read<{ history: History }>("services.detail", { service_id: id }).then((r) => (setH(r.history), setErr("")), (e) => setErr(errMessage(e)));
  }, [id, loaded, !s, s?.checked, s?.state.key]);
  if (!s) {
    if (part) {
      return (
        <div class="service-view">
          {loaded ? <p class="error" role="alert">No such check.</p> : error ? <p class="error" role="alert">{error}</p> : <Skeleton />}
        </div>
      );
    }
    return (
      <div class="service-view service-page">
        <PageHead
          title="Check"
          status={loaded ? "No such check" : undefined}
          tone={loaded ? "bad" : undefined}
          back={{ label: "Stacks", href: "/app/apps" }}
          tabs={dockerTabs("stacks")}
        />
        <div class="service-body">
          {loaded ? <><p class="error" role="alert">No such check.</p><p><a href="/app/apps">Back to Docker</a></p></> : error ? <p class="error" role="alert">{error}</p> : <Skeleton />}
        </div>
      </div>
    );
  }
  const paused = s.state.key === "paused";
  const now = Date.now() / 1000;
  const certDays = s.cert_end ? Math.floor((s.cert_end - now) / 86400) : null;
  const tone = s.state.tone === "bad" ? "bad" as const : s.state.tone === "warn" ? "warn" as const : undefined;
  const actions = (
    <>
      {(s.link || isWeb(s)) && <a class="bt" href={s.link || webAddress(s)} target="_blank" rel="noopener noreferrer">Open</a>}
      {!paused && <button type="button" class="bt" disabled={act.busy} onClick={() => void act.run(() => op<{ state: string; detail: string }>("services.check", { service_id: s.id }), (r) => (r.state === "down" ? `It does not answer: ${r.detail}.` : `It answers: ${r.detail}.`))}>{act.busy ? "Checking…" : "Check now"}</button>}
      <button type="button" class="bt" disabled={act.busy} onClick={() => void act.run(() => op("services.pause", { service_id: s.id, paused: !paused }), () => (paused ? "Checked every minute again." : "Paused. No checks and no alerts until you resume it."))}>{paused ? "Resume" : "Pause"}</button>
      <button type="button" class="bt" aria-expanded={editing} onClick={() => setEditing(!editing)}>{editing ? "Close" : "Change"}</button>
      <Confirm label="Remove" title={`Remove ${s.name}?`} confirmLabel="Remove" secondary busy={act.busy} onConfirm={async () => { if (await act.run(() => op("services.remove", { service_id: s.id }), () => "Removed.")) navigate("/app/apps"); }}>
        Its uptime history and outages go with it.
      </Confirm>
    </>
  );
  const meta = (
    <p class="s svc-line">
      {s.kind_label} · {isWeb(s) ? <a href={webAddress(s)} target="_blank" rel="noopener noreferrer">{targetOf(s)}</a> : <span class="num">{targetOf(s)}</span>}
      {s.ms > 0 && <> · answers in {s.ms} ms</>}
      {s.state.detail && !paused && <> · {s.state.detail}</>}
      {s.checked > 0 && <> · checked {ago(s.checked)}</>}
      {certDays !== null && <> · <span class={certDays < 14 ? "bad-text" : ""}>certificate ends in {certDays} days</span></>}
    </p>
  );
  const body = (
    <>
      {err && <p class="error" role="alert">{err}</p>}
      {!h && !err && <Skeleton />}
      {h && (
        <>
          <section class="service-uptime" aria-label="Uptime">
            <h2 class="ph-section">Uptime</h2>
            <dl>
              {(["24h", "7d", "30d", "90d"] as const).map((k) => (
                <div key={k}>
                  <dt>{({ "24h": "Last 24 hours", "7d": "7 days", "30d": "30 days", "90d": "90 days" } as const)[k]}</dt>
                  <dd>{pct(h.uptime[k])}</dd>
                </div>
              ))}
            </dl>
          </section>
          <section class="pn span" aria-label="The last 90 days">
            <div class="pn-h"><h2 class="ph-section">Last 90 days</h2><span class="s">One bar per day</span></div>
            <div class="pb"><Bars big bars={h.days.map(dayBar)} label={`Uptime per day. ${h.days.filter((d) => d[1] != null && d[1] < 99.95).length} days with an outage.`} /></div>
          </section>
          <IfItStops checkId={s.id} name={s.name} />
          <section class="pn span" aria-label="Answer times">
            <div class="pn-h"><h2 class="ph-section">Answer times</h2><span class="s">Last 24 hours</span></div>
            <Times times={h.times} />
          </section>
          <section class="pn span" aria-label="Outages">
            <div class="pn-h"><h2 class="ph-section">Outages</h2><span class="s">{h.outages.length ? `${h.outages.length === 50 ? "Latest 50" : h.outages.length} in the last year` : ""}</span></div>
            {!h.outages.length && <p class="pad s">None since OpsDesk started checking.</p>}
            <ul class="rows">
              {h.outages.map((o) => (
                <li key={o.started}>
                  <span class="two"><strong>{o.detail || "No answer"}</strong><small>{stamp(o.started)}</small></span>
                  <span class="num nw">{o.ended ? dur(o.ended - o.started) : <St tone="bad">{`Down for ${dur(now - o.started)}`}</St>}</span>
                </li>
              ))}
            </ul>
          </section>
        </>
      )}
    </>
  );
  const rest = (
    <>
      {meta}
      {!paused && s.checked > 0 && serverNow() - s.checked > 600 && (
        <p class="warn-line" role="status">Checks stopped {ago(s.checked)}</p>
      )}
      <Status error={act.error} note={act.note} />
      {!paused && <Explain kind="service" subject={s.id} label={s.state.key === "down" ? "Find out why" : "Explain its outages"} saved />}
      {editing && (
        <section class="pn span" aria-label="Change this check"><div class="pb pt"><CheckForm edit={s} key={s.id} done={() => setEditing(false)} /></div></section>
      )}
      {body}
    </>
  );
  if (part) {
    return (
      <section class="service-view svc-part" aria-label={`Check of ${s.name}`}>
        <div class="section-head">
          <h2 class="ph-section">{s.name}</h2>
          <St tone={s.state.tone}>{s.state.label}</St>
        </div>
        <div class="btn-row">{actions}</div>
        {rest}
      </section>
    );
  }
  return (
    <div class="service-view service-page">
      <PageHead
        title={s.name}
        status={s.state.label}
        tone={tone}
        back={{ label: "Stacks", href: "/app/apps" }}
        tabs={dockerTabs("stacks")}
        actions={actions}
      />
      <div class="service-body">{rest}</div>
    </div>
  );
}
