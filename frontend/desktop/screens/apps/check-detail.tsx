// The right pane for a service check: state, address, actions and uptime history.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../../src/api";
import { ago, dur } from "../../../src/format";
import { serverNow } from "../../../src/store";
import { toneClass } from "../../pieces";
import { openPage } from "../../nav";
import { DayBars, HourBars, TimesChart } from "./charts";
import { checkNow, confirmAsk, ExplainButton, pauseCheck, removeCheck, StatusLine, useAct } from "./common";
import { errText } from "./common";
import { CheckIcon } from "./icon";
import type { History } from "./types";
import { isWeb, openLink, pct, stamp, targetOf } from "./types";
import type { Service } from "../../../src/types";

export function CheckDetail({
  s,
  onChanged,
  onEdit,
  onRemoved,
}: {
  s: Service;
  onChanged: () => void;
  onEdit: (s: Service) => void;
  onRemoved: (s: Service) => void;
}) {
  const act = useAct(onChanged);
  const [hist, setHist] = useState<History | null>(null);
  const [hErr, setHErr] = useState("");
  const [turn, setTurn] = useState(0);
  const paused = s.state.key === "paused";
  const certDays = s.cert_end ? Math.floor((s.cert_end - Date.now() / 1000) / 86400) : null;
  const href = openLink(s);

  useEffect(() => {
    let stop = false;
    setHErr("");
    read<{ history: History }>("services.detail", { service_id: s.id }).then(
      (r) => !stop && setHist(r.history),
      (e) => !stop && setHErr(errText(e)),
    );
    return () => void (stop = true);
  }, [s.id, s.checked, s.state.key, turn]);

  async function remove() {
    const ok = await confirmAsk(`Remove ${s.name}?`, "Its uptime history and outages go with it.", "Remove");
    if (!ok) return;
    const text = await act.run(() => removeCheck(s), (x) => x);
    if (text) onRemoved(s);
  }

  return (
    <div class="ap-detailbody">
      <div class="ap-dhead">
        <span class="ap-dicon"><CheckIcon service={s} size={26} /></span>
        <div class="ap-title">
          <h2 class="ph-section">{s.name}</h2>
          <small>{s.kind_label}{s.section ? ` · ${s.section}` : ""}</small>
        </div>
        <span class={`ap-pill ${toneClass(s.state.tone)}`}>{s.state.label}</span>
      </div>

      <p class="ap-addressrow">
        <span class="ap-label">Address</span>
        {href ? (
          <a class="ap-address" href={href} target="_blank" rel="noopener noreferrer">{isWeb(s) ? targetOf(s) : href}</a>
        ) : (
          <span class="ap-mono">{targetOf(s)}</span>
        )}
      </p>
      <p class="ap-line">
        {s.state.detail && !paused ? `${s.state.detail} · ` : ""}
        {s.checked > 0 ? `checked ${new Date(s.checked * 1000).toLocaleString()}` : "not checked yet"}
        {certDays !== null && (
          <>
            {" · "}
            <span class={certDays < 14 ? "ap-bad" : ""}>certificate ends in {certDays} days</span>
          </>
        )}
      </p>
      {!paused && s.checked > 0 && serverNow() - s.checked > 600 && (
        <p class="ap-flash ap-warn" role="status">Checks stopped {ago(s.checked)}</p>
      )}

      <div class="ap-actions">
        {href && <a class="ap-btn" href={href} target="_blank" rel="noopener noreferrer">Open</a>}
        {!paused && (
          <button type="button" class="ap-btn primary" disabled={act.busy} onClick={() => void act.run(() => checkNow(s), (x) => x)}>
            {act.busy ? "Checking…" : "Check now"}
          </button>
        )}
        <button type="button" class="ap-btn" disabled={act.busy} onClick={() => void act.run(() => pauseCheck(s, !paused), (x) => x)}>
          {paused ? "Resume" : "Pause"}
        </button>
        <button type="button" class="ap-btn" onClick={() => onEdit(s)}>Change</button>
        <button type="button" class="ap-btn ap-quiet" disabled={act.busy} onClick={() => void remove()}>Remove</button>
        <ExplainButton kind="service" subject={s.id} label={s.state.key === "down" ? "Find out why" : "Explain its outages"} />
      </div>
      <StatusLine error={act.error} note={act.note} />

      {!paused && (
        <p class="ap-linkrow">
          If it stops answering:{" "}
          <button type="button" class="ap-linkbtn" onClick={() => openPage("/settings/healing")}>Set up a restart</button>
        </p>
      )}

      {hErr && (
        <p class="ap-err" role="alert">
          {hErr}{" "}
          <button type="button" class="ap-linkbtn" onClick={() => setTurn((n) => n + 1)}>Try again</button>
        </p>
      )}
      {!hist && !hErr && <p class="ap-muted" role="status">Loading uptime…</p>}
      {hist && (
        <>
          <div class="ap-figs">
            <div><strong>{s.ms ? `${s.ms} ms` : "—"}</strong><small>Last answer</small></div>
            {(["24h", "7d", "30d", "90d"] as const).map((k) => (
              <div key={k}>
                <strong>{pct(hist.uptime[k])}</strong>
                <small>{{ "24h": "Last 24 h", "7d": "7 days", "30d": "30 days", "90d": "90 days" }[k]}</small>
              </div>
            ))}
          </div>

          <section class="ap-section" aria-label="The last 24 hours">
            <h2 class="ph-section">Last 24 hours <small>one bar per hour</small></h2>
            <HourBars hours={s.hours} />
          </section>

          <section class="ap-section" aria-label="The last 90 days">
            <h2 class="ph-section">Last 90 days <small>one bar per day</small></h2>
            <DayBars days={hist.days} />
          </section>

          <section class="ap-section" aria-label="Answer times">
            <h2 class="ph-section">Answer times <small>last 24 hours</small></h2>
            <TimesChart times={hist.times} />
          </section>

          <section class="ap-section" aria-label="Outages">
            <h2 class="ph-section">
              Outages{" "}
              <small>{hist.outages.length ? `${hist.outages.length === 50 ? "Latest 50" : hist.outages.length} in the last year` : ""}</small>
            </h2>
            {!hist.outages.length ? (
              <p class="ap-muted">None since OpsDesk started checking.</p>
            ) : (
              <ul class="ap-rows">
                {hist.outages.map((o) => (
                  <li key={o.started} class="ap-rowline">
                    <span class="ap-titlerow">
                      <strong>{o.detail || "No answer"}</strong>
                      <small>{stamp(o.started)}</small>
                    </span>
                    <span class="ap-num">
                      {o.ended ? dur(o.ended - o.started) : <span class="ap-bad">Down for {dur(Date.now() / 1000 - o.started)}</span>}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </>
      )}
    </div>
  );
}
