// Traffic history chart and range labels for a VPN client.

export type ClientHistPoint = {
  start: number;
  label: string;
  rx: number;
  tx: number;
  rx_h: string;
  tx_h: string;
  x: number;
  w: number;
  rx_pct: number;
  tx_pct: number;
};
export type ClientPeriod = { start: number; end: number; ongoing?: boolean };
export type ClientHistory = {
  range: string;
  points: ClientHistPoint[];
  periods: ClientPeriod[];
  has_data: boolean;
  peak: number;
  peak_h: string;
  half_h: string;
};

export const HIST_RANGES = [
  ["24h", "24 h"],
  ["7d", "7 d"],
  ["30d", "30 d"],
] as const;

export function TrafficChart({ hist, name }: { hist: ClientHistory; name: string }) {
  return (
    <div>
      {/* Only the bars stretch with the card; the labels are ordinary text, so they stay the same size on any screen. */}
      <div class="tchart">
        <div class="tchart-y" aria-hidden="true">
          <span>{hist.peak_h}</span>
          <span>{hist.half_h}</span>
          <span>0</span>
        </div>
        <svg viewBox="0 0 100 100" preserveAspectRatio="none" role="img" aria-label={`Traffic for ${name} over ${hist.range}`}>
          {[0, 50, 100].map((y) => (
            <line key={y} class="chart-grid" x1="0" y1={y} x2="100" y2={y} vector-effect="non-scaling-stroke" />
          ))}
          {hist.points.map((p, i) => (
            <g key={i}>
              <title>{`${p.label}: ↓ ${p.tx_h} · ↑ ${p.rx_h}`}</title>
              <rect class="bar-down" x={p.x} y={100 - p.tx_pct} width={p.w} height={p.tx_pct} />
              <rect class="bar-up" x={p.x} y={100 - p.tx_pct - p.rx_pct} width={p.w} height={p.rx_pct} />
            </g>
          ))}
        </svg>
        {hist.points.length > 0 && (
          <div class="tchart-x" aria-hidden="true">
            <span>{hist.points[0].label}</span>
            <span>{hist.points[hist.points.length - 1].label}</span>
          </div>
        )}
      </div>
      <p class="sub chart-legend">
        <span class="legend-item"><span class="legend-swatch legend-host" aria-hidden="true" /> ↓ Received</span>
        <span class="legend-item"><span class="legend-swatch legend-up" aria-hidden="true" /> ↑ Sent</span>
      </p>
      <details class="att-dismissed">
        <summary>Traffic table ({hist.range})</summary>
        <div class="table-wrap">
          <table class="table">
            <thead>
              <tr><th>Period</th><th class="num">↓ Received</th><th class="num">↑ Sent</th></tr>
            </thead>
            <tbody>
              {hist.points.map((p, i) => (
                <tr key={i}>
                  <td>{p.label}</td>
                  <td class="num">{p.tx_h}</td>
                  <td class="num">{p.rx_h}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  );
}

