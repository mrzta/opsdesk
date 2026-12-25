// The Security tab of Updates: what to fix first, every server and OpsDesk itself, and CrowdSec when present.
import { useState } from "preact/hooks";
import { ago } from "../../format";
import { usePlus } from "../../plus";
import { Skeleton } from "../../ui";
import { St } from "../dash/bits";
import { Blocked, openBlockWindow } from "./crowdsec";
import {
  fmtNum, hostHref, overviewState, stateOf, toFixRows, useOverview, type FlatFinding,
} from "./data";
import { openFinding } from "./server";
import { PageHead } from "../../page-head";
import "./security.css";

export function SecurityIndexView() {
  const { data, error, reload } = useOverview();
  const [expanded, setExpanded] = useState(false);
  const [csToken, setCsToken] = useState(0);

  const rows = data ? toFixRows(data) : [];
  const csEntries = (data?.servers ?? []).filter((s) => !!s.crowdsec);
  const csList = csEntries.map((s) => ({ host_id: s.host_id, name: s.name }));

  function refreshAll() {
    void reload();
    setCsToken((n) => n + 1);
  }

  usePlus(() => (
    csList.length
      ? [{ label: "Block an address", run: () => openBlockWindow({ servers: csList, onDone: refreshAll }) }]
      : []
  ));

  if (!data && !error) return (
    <>
      <PageHead title="Security" status="Loading security" actions={<a class="bt" href="/app/settings/security">Signing in</a>} />
      <Skeleton rows={5} label="Reading the security check-up" />
    </>
  );
  if (!data) {
    return (
      <>
        <PageHead title="Security" status="Security data is not available" tone="bad" actions={<a class="bt" href="/app/settings/security">Signing in</a>} />
        <p class="error" role="alert">{error}</p>
        <div class="btn-row">
          <button type="button" class="btn secondary" onClick={() => void reload()}>Try again</button>
        </div>
      </>
    );
  }

  const st = overviewState(data);
  const shown = expanded ? rows : rows.slice(0, 8);
  const open = (row: FlatFinding) => openFinding({
    finding: row.finding,
    hostId: row.host_id,
    hostName: row.host_name,
    reload: refreshAll,
  });
  const selfSt = stateOf({ checked_at: data.updated_at, reachable: true, counts: data.opsdesk_counts });

  return (
    <>
      <PageHead
        title="Security"
        status={st.label}
        tone={st.tone === "bad" ? "bad" : st.tone === "warn" ? "warn" : undefined}
        actions={<a class="bt" href="/app/settings/security">Signing in</a>}
      />
      {error && <p class="error" role="alert">{error}</p>}
      <div class="grid12">
        <section class="pn w8" aria-label="Fix first">
          <div class="pn-h">
            <h2 class="ph-section">Fix first</h2>
          </div>
          {rows.length === 0 ? (
            <p class="pad s sec-calm">Nothing needs fixing.</p>
          ) : (
            <>
              <ul class="rows sec-fixes">
                {shown.map((row) => (
                  <li key={row.key} class="sec-fix-row">
                    <button type="button" class="sec-row-main" onClick={() => open(row)}>
                      <span class="two">
                        <strong>{row.finding.title}</strong>
                        <small>
                          <span class="sec-where">{row.host_name}</span> · {row.finding.detail}
                        </small>
                      </span>
                    </button>
                    <button
                      type="button"
                      class={row.finding.fix ? "bt go" : "bt"}
                      onClick={() => open(row)}
                    >
                      {row.finding.fix ? "Fix" : "How to fix"}
                    </button>
                  </li>
                ))}
              </ul>
              {rows.length > 8 && !expanded && (
                <div class="sec-pad">
                  <button type="button" class="bt" onClick={() => setExpanded(true)}>
                    Show all {rows.length}
                  </button>
                </div>
              )}
            </>
          )}
        </section>

        <section class="pn w4" aria-label="Servers">
          <div class="pn-h"><h2 class="ph-section">Servers</h2></div>
          {csEntries.length > 0 && (
            <p class="pad s sec-note">CrowdSec watches server logs and blocks addresses that attack them.</p>
          )}
          <ul class="rows sec-servers">
            {data.servers.map((s) => {
              const sst = stateOf(s);
              return (
                <li key={s.host_id} class="sec-server-row">
                  <div class="sec-server-line">
                    <a href={hostHref(s.host_id)}><strong>{s.name}</strong></a>
                    <St tone={sst.tone}>{sst.label}</St>
                  </div>
                  <div class="sec-server-meta">
                    <span class="s">
                      {s.checked_at ? `Checked ${ago(s.checked_at)}` : "Never checked"}
                    </span>
                    {s.crowdsec && (
                      <span class="s sec-csline">
                        CrowdSec: {fmtNum(s.crowdsec.own_bans)} blocked here, {fmtNum(s.crowdsec.dropped_packets)} packets dropped
                      </span>
                    )}
                  </div>
                </li>
              );
            })}
            <li key="opsdesk" class="sec-server-row">
              <div class="sec-server-line">
                <a href="/app/settings/security/opsdesk"><strong>OpsDesk itself</strong></a>
                <St tone={selfSt.tone}>{selfSt.label}</St>
              </div>
              <div class="sec-server-meta">
                <span class="s">Checked {ago(data.updated_at)}</span>
              </div>
            </li>
          </ul>
        </section>

        {csEntries.length > 0 && (
          <section class="w12" aria-label="Blocked addresses">
            <Blocked
              machines={csList}
              without={data.servers.filter((s) => !s.crowdsec && s.checked_at && s.reachable)}
              unchecked={data.servers.filter((s) => !s.crowdsec && !(s.checked_at && s.reachable))}
              token={csToken}
              onChanged={() => void reload()}
            />
          </section>
        )}
      </div>
    </>
  );
}
