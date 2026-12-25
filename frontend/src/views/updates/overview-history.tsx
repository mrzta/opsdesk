// The last 90 days in one small bar chart: runs per week, failed runs in a second colour.
import type { OvHistory } from "./overview-types";

export function HistoryPanel({ history }: { history: OvHistory }) {
  if (!history.available) return null;
  const weeks = history.weeks;
  const max = Math.max(1, ...weeks.map((w) => w.runs));
  const W = 280;
  const H = 76;
  const gap = 3;
  const bw = (W - gap * (weeks.length - 1)) / weeks.length;
  return (
    <section class="pn uo-history" id="uo-history" aria-label="The last 90 days">
      <div class="pn-h">
        <h2 class="ph-section">The last 90 days</h2>
        <span class="s">Runs per week</span>
      </div>
      <div class="uo-hist-body">
        <div class="uo-chart-wrap">
          <svg
            class="uo-bars"
            viewBox={`0 0 ${W} ${H + 2}`}
            role="img"
            aria-label={`Runs per week over the last 90 days: ${history.runs} runs, ${history.failed} failed, ${history.packages} packages installed.`}
          >
            <line class="uo-bars-base" x1="0" x2={W} y1={H} y2={H} />
            {weeks.map((w, i) => {
              const x = i * (bw + gap);
              const totalH = w.runs ? Math.max(2, (w.runs / max) * H) : 0;
              const failH = w.failed ? Math.max(2, (w.failed / max) * H) : 0;
              const okH = Math.max(0, totalH - failH);
              return (
                <g key={w.start}>
                  {okH > 0 && <rect class={w.current ? "uo-bar-run uo-bar-current" : "uo-bar-run"} x={x} y={H - totalH} width={bw} height={okH} rx="1" />}
                  {failH > 0 && <rect class={w.current ? "uo-bar-fail uo-bar-current-fail" : "uo-bar-fail"} x={x} y={H - failH} width={bw} height={failH} rx="1" />}
                </g>
              );
            })}
          </svg>
          <div class="uo-chart-x">
            <span>{weeks[0]?.label}</span>
            <span>{weeks[weeks.length - 1]?.current ? "this week" : weeks[weeks.length - 1]?.label}</span>
          </div>
          <p class="uo-legend">
            <span><i class="uo-sw uo-sw-run" />Runs</span>
            <span><i class="uo-sw uo-sw-fail" />Failed runs</span>
          </p>
        </div>
        <dl class="uo-hist-nums">
          <div><dt>Runs</dt><dd>{history.runs}</dd></div>
          <div><dt>Failed</dt><dd class={history.failed ? "bad-text" : ""}>{history.failed}</dd></div>
          <div><dt>Packages installed</dt><dd>{history.packages}</dd></div>
        </dl>
      </div>
    </section>
  );
}
