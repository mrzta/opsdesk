// Uptime bars and the answer-time chart of one check.
import { useRef, useState } from "preact/hooks";
import type { History } from "./types";
import { dayLabel } from "./types";

type Word = "u" | "s" | "p" | "d" | "-";
const TALL: Record<Word, number> = { u: 14, s: 14, p: 17, d: 20, "-": 6 };
const WORD: Record<string, Word> = { u: "u", s: "s", p: "p", d: "d", "-": "-" };
const WORDS: Record<Word, string> = {
  u: "answered all the time",
  s: "answered, at times slowly",
  p: "away for a part of it",
  d: "away",
  "-": "not measured",
};

export function HourBars({ hours }: { hours: string }) {
  const now = Date.now();
  const bars = [...hours].map((c, i) => {
    const from = new Date(now - (hours.length - 1 - i) * 3600_000);
    const word = WORD[c] ?? "-";
    return { word, title: `${String(from.getHours()).padStart(2, "0")}:00 ${WORDS[word]}` };
  });
  const bad = bars.filter((b) => b.word === "p" || b.word === "d").length;
  return (
    <span class="ap-hours" role="img" aria-label={bad ? `Away in ${bad} of the last 24 hours` : "No outage in the last 24 hours"}>
      <svg viewBox={`0 0 ${bars.length * 5 - 1} 20`} preserveAspectRatio="none" aria-hidden="true">
        {bars.map((b, i) => (
          <rect key={i} class={`ap-ub ap-ub-${b.word}`} x={i * 5} y={20 - TALL[b.word]} width="4" height={TALL[b.word]}>
            <title>{b.title}</title>
          </rect>
        ))}
      </svg>
    </span>
  );
}

export function DayBars({ days }: { days: History["days"] }) {
  const bars = days.map((d) => {
    const p = d[1];
    const word: Word = p == null ? "-" : p >= 99.95 ? "u" : p >= 95 ? "p" : "d";
    return { word, title: dayLabel(d) };
  });
  const bad = days.filter((d) => d[1] != null && d[1] < 99.95).length;
  if (!bars.length) return <p class="ap-muted">No daily history yet.</p>;
  return (
    <span class="ap-daybars" role="img" aria-label={`Uptime per day. ${bad} days with an outage.`}>
      <svg viewBox={`0 0 ${bars.length * 5 - 1} 20`} preserveAspectRatio="none" aria-hidden="true">
        {bars.map((b, i) => (
          <rect key={i} class={`ap-ub ap-ub-${b.word}`} x={i * 5} y={20 - TALL[b.word]} width="4" height={TALL[b.word]}>
            <title>{b.title}</title>
          </rect>
        ))}
      </svg>
    </span>
  );
}

const W = 600;
const H = 120;
const clock = (ts: number) => new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });

export function TimesChart({ times }: { times: History["times"] }) {
  const [at, setAt] = useState<number | null>(null);
  const box = useRef<SVGSVGElement>(null);
  const seen = times.filter((t) => t[1] != null).map((t) => t[1]!);
  if (seen.length < 2) return <p class="ap-muted">The chart starts once there are a few answers.</p>;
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
  const max = Math.max(...seen);
  return (
    <div class="ap-chartwrap">
      <p class="ap-muted" aria-live="off">
        {point ? (
          <>
            {clock(point[0])}: <strong class="ap-num">{point[1] == null ? "no answer" : `${point[1]} ms`}</strong>
          </>
        ) : (
          <>
            Usually <strong class="ap-num">{usual} ms</strong>, at most {max} ms
          </>
        )}
      </p>
      <svg
        class="ap-chart"
        ref={box}
        viewBox={`0 0 ${W} ${H}`}
        preserveAspectRatio="none"
        role="img"
        aria-label={`Answer times over the last day: usually ${usual} ms, at most ${max} ms`}
        onPointerMove={(e) => {
          const r = box.current!.getBoundingClientRect();
          setAt(from + ((e.clientX - r.left) / r.width) * (end - from));
        }}
        onPointerLeave={() => setAt(null)}
      >
        {[0.5, 1].map((f) => (
          <g key={f}>
            <line class="ap-chart-grid" x1="0" x2={W} y1={y((top / 1.15) * f)} y2={y((top / 1.15) * f)} />
          </g>
        ))}
        {times.filter((t) => t[2] > 0).map((t) => (
          <rect key={t[0]} class="ap-chart-down" x={Math.max(0, x(t[0]) - 3)} y="0" width="6" height={H} opacity="0.35" />
        ))}
        {lines.map((l, i) =>
          l.includes(" ") ? (
            <polyline key={i} class="ap-chart-line" points={l} />
          ) : (
            <path key={i} class="ap-chart-one" d={`M${l.replace(",", " ")}h0`} />
          ),
        )}
        {point && <line class="ap-chart-cross" x1={x(point[0])} x2={x(point[0])} y1="0" y2={H} />}
      </svg>
      <div class="ap-chart-times" aria-hidden="true">
        {[0, 6, 12, 18, 24].map((h) => <span key={h}>{clock(from + h * 3600)}</span>)}
      </div>
    </div>
  );
}
