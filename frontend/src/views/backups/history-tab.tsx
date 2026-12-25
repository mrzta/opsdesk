// "History" tab: plain table of the newest 100 runs; clicking a failed row shows its text.
import { ChevronDown, ChevronRight } from "lucide-preact";
import { Fragment } from "preact";
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { St } from "../dash/bits";
import { backupErr, fmtDur, fmtSize, fmtTime, runKindLabel, runResultInfo } from "./data";
import type { Run } from "./types";

export function HistoryTab({ refreshKey }: { refreshKey: string }) {
  const [runs, setRuns] = useState<Run[] | null>(null);
  const [err, setErr] = useState("");
  const [openId, setOpenId] = useState<number | null>(null);

  useEffect(() => {
    let alive = true;
    setErr("");
    read<{ runs: Run[] }>("backup_plans.history").then(
      (r) => {
        if (!alive) return;
        setRuns(r.runs);
      },
      (e) => {
        if (!alive) return;
        setRuns([]);
        setErr(backupErr(e));
      },
    );
    return () => {
      alive = false;
    };
  }, [refreshKey]);

  if (err) return <p class="bk-err" role="alert">{err}</p>;
  if (runs === null) return <p class="bk-muted" role="status">Reading history…</p>;
  if (runs.length === 0) return <p class="bk-muted">Nothing has run yet.</p>;

  return (
    <div class="bk-tw">
      <table class="bk-table">
        <thead>
          <tr>
            <th>When</th>
            <th>Backup</th>
            <th>What</th>
            <th>Result</th>
            <th class="bk-num">How long</th>
            <th class="bk-num">New data</th>
          </tr>
        </thead>
        <tbody>
          {runs.map((r) => {
            const res = runResultInfo(r.result);
            const hasText = r.result === "failed" && !!r.text;
            const expanded = openId === r.id;
            return (
              <Fragment key={r.id}>
                <tr
                  class={hasText ? "bk-row-fail" : undefined}
                  onClick={hasText ? () => setOpenId(expanded ? null : r.id) : undefined}
                >
                  <td>{fmtTime(r.started)}</td>
                  <td>
                    {hasText ? (
                      <button
                        type="button"
                        class="bk-run-btn"
                        aria-expanded={expanded}
                        onClick={(e) => {
                          e.stopPropagation();
                          setOpenId(expanded ? null : r.id);
                        }}
                      >
                        {expanded ? <ChevronDown size={14} aria-hidden="true" /> : <ChevronRight size={14} aria-hidden="true" />}
                        <span>{r.plan_name}</span>
                      </button>
                    ) : (
                      r.plan_name
                    )}
                  </td>
                  <td>{runKindLabel(r.kind)}</td>
                  <td><St tone={res.tone}>{res.label}</St></td>
                  <td class="bk-num">{fmtDur(r)}</td>
                  <td class="bk-num">{r.kind === "backup" && r.added > 0 ? fmtSize(r.added) : "—"}</td>
                </tr>
                {expanded && hasText && (
                  <tr class="bk-row-detail">
                    <td colSpan={6}>{r.text}</td>
                  </tr>
                )}
              </Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
