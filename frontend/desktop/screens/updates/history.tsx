// History: the last 90 days by week, and what was installed, restarted or snapshotted, newest first.
import { useState } from "preact/hooks";
import type { Device } from "../../../src/types";
import { clock, type FleetRun } from "../../../src/views/updates/common";
import { deviceForHost, type OvData, type OvHistory } from "../../../src/views/updates/overview-types";
import { openPage } from "../../nav";
import { useRead, Wait } from "./ui";
import { count, moveRows, serverPath, show } from "./util";

const KINDS = ["os", "stacks", "reboot", "snapshot"];

function what(r: FleetRun): string {
  if (r.kind === "os") return r.action === "security" ? "Security updates" : r.action === "chosen" ? "Chosen updates" : "All updates";
  if (r.kind === "stacks") return "Containers";
  if (r.kind === "reboot") return r.action === "scheduled" ? "Restart planned" : r.action === "cancel" ? "Restart cancelled" : "Restart";
  return `Snapshot ${r.action}`;
}

function result(r: FleetRun): { tone: "good" | "bad" | "warn"; word: string } {
  if (r.result === "ok") return { tone: "good", word: "Done" };
  if (r.result === "running") return { tone: "warn", word: "Running" };
  if (r.result === "pending_reboot") return { tone: "warn", word: "Restarting" };
  return { tone: "bad", word: r.result === "rolled_back" ? "Rolled back" : "Failed" };
}

function Weeks({ h }: { h: OvHistory }) {
  const max = Math.max(1, ...h.weeks.map((w) => w.runs));
  const bw = 280 / h.weeks.length;
  return (
    <div class="up-head">
      <svg class="up-bars" viewBox="0 0 280 40" preserveAspectRatio="none" role="img" aria-label={`Runs per week over the last 90 days: ${h.runs} runs, ${h.failed} failed.`}>
        {h.weeks.map((w, i) => {
          const total = w.runs ? Math.max(2, (w.runs / max) * 40) : 0;
          const failed = w.failed ? Math.max(2, (w.failed / max) * 40) : 0;
          return (
            <g key={w.start}>
              <title>{`${w.label}: ${count(w.runs, "run")}, ${w.failed} failed`}</title>
              <rect class="up-run" x={i * bw} y={40 - total} width={bw - 3} height={Math.max(0, total - failed)} />
              <rect class="up-fail" x={i * bw} y={40 - failed} width={bw - 3} height={failed} />
            </g>
          );
        })}
      </svg>
      <span class="dk-muted">Last 90 days: {count(h.runs, "run")}, {h.failed} failed, {count(h.packages, "package")} installed</span>
    </div>
  );
}

export function History({ devices, data }: { devices: Device[]; data: OvData | null }) {
  const { data: fleet, error, reload } = useRead<{ runs: FleetRun[] }>("patching.runs_fleet", { limit: 100 });
  const [onlyFailed, setOnlyFailed] = useState(() => new URLSearchParams(location.search).has("failed"));
  if (!fleet) return <Wait what="The history" error={error} retry={reload} />;
  const runs = fleet.runs.filter((x) => KINDS.includes(x.kind));
  const failed = runs.filter((r) => result(r).tone === "bad");
  const shown = onlyFailed ? failed : runs;
  const why = (r: FleetRun) => data?.lately.find((l) => l.bad && l.host_id === r.host_id && l.ts === r.ts)?.failed_why ?? "";
  return (
    <>
      {data?.history.available && <Weeks h={data.history} />}
      <div class="up-head">
        <h2 class="ph-section">What was installed</h2>
        <label class="up-check"><input type="checkbox" checked={onlyFailed} onChange={(e) => setOnlyFailed(e.currentTarget.checked)} /> Failed only ({failed.length})</label>
        <button type="button" class="dk-link" onClick={() => openPage("/activity?cat=updates")}>Logs</button>
      </div>
      {!shown.length ? (
        <p class="dk-muted">{onlyFailed ? "Nothing failed lately." : "Nothing has been installed yet."}</p>
      ) : (
        <div class="up-tablebox" onKeyDown={moveRows}>
          <table class="up-table up-t-uphist">
            <thead><tr><th>When</th><th>Server</th><th>What</th><th>Result</th><th>Details</th><th>By</th><th>Took</th></tr></thead>
            <tbody>
              {shown.map((r) => {
                const res = result(r);
                const dev = deviceForHost(devices, r.host_id);
                const detail = [r.summary, why(r)].filter(Boolean).join(" · ");
                return (
                  <tr key={`${r.host_id}-${r.ts}-${r.kind}-${r.action}`}>
                    <td data-label="When">{clock(r.ts)}</td>
                    <td data-label="Server" title={r.host_name}>
                      {dev ? <button type="button" data-row class="dk-link" onClick={() => show(serverPath(dev.id))}>{r.host_name}</button> : r.host_name}
                    </td>
                    <td class="up-t-primary">{what(r)}</td>
                    <td data-label="Result" class={res.tone}>{res.word}</td>
                    <td data-label="Details" title={detail}>{detail}</td>
                    <td data-label="By">{r.actor || "automatic"}</td>
                    <td data-label="Took">{r.duration_secs ? (r.duration_secs >= 60 ? `${Math.floor(r.duration_secs / 60)} min` : `${r.duration_secs} s`) : ""}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
