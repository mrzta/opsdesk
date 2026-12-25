// Uptime at a glance: one bar per hour or day. Widths and heights are SVG attributes (strict CSP).

export type Bar = { word: "u" | "s" | "p" | "d" | "-"; title: string };

const TALL = { u: 14, s: 14, p: 17, d: 20, "-": 6 } as const;

export function Bars({ bars, label, big }: { bars: Bar[]; label: string; big?: boolean }) {
  return (
    <svg class={`ubars${big ? " big" : ""}`} viewBox={`0 0 ${bars.length * 5 - 1} 20`} preserveAspectRatio="none" role="img" aria-label={label}>
      {bars.map((b, i) => (
        <rect class={`ub ${b.word === "-" ? "none" : b.word}`} x={i * 5} y={20 - TALL[b.word]} width="4" height={TALL[b.word]} key={i}>
          <title>{b.title}</title>
        </rect>
      ))}
    </svg>
  );
}

const WORD = { u: "answered all the time", s: "answered, at times slowly", p: "away for a part of it", d: "away", "-": "not measured" } as const;

/** The last 24 hours of a service, from its letters. */
export function HourBars({ hours }: { hours: string }) {
  const now = Date.now();
  const bars = [...hours].map((c, i) => {
    const from = new Date(now - (hours.length - 1 - i) * 3600_000);
    const word = (c in WORD ? c : "-") as Bar["word"];
    return { word, title: `${String(from.getHours()).padStart(2, "0")}:00 ${WORD[word]}` };
  });
  const bad = bars.filter((b) => b.word === "p" || b.word === "d").length;
  return <Bars bars={bars} label={bad ? `Away in ${bad} of the last 24 hours` : "No outage in the last 24 hours"} />;
}

export const pct = (n: number | null | undefined) => (n == null ? "—" : `${n === 100 ? "100" : n.toFixed(n > 99 ? 2 : 1)}%`);
