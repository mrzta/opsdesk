// The 3D picture: servers as towers on a floor (taller is busier), everything else as small blocks in front.
// Plain SVG drawn from the numbers, no library: colours come from depth.css, so it follows light and dark.
import type { JSX } from "preact";
import { useEffect, useId, useRef, useState } from "preact/hooks";
import type { Tone } from "./types";

export type Thing = {
  id: string; name: string; tone: Tone; on: boolean;
  tower?: boolean; // a server; else a small block in the shape of its type
  hub?: boolean; // the server OpsDesk runs on: the VPN lines start there
  type?: string; load?: number; mem?: number; fresh?: boolean;
};
export type Floor = { key: string; label: string; things: Thing[] };
type P2 = [number, number];
type Placed = Thing & { x: number; y: number; w: number; l: number; h: number };

const COS = 0.866, EDGE = 0.42;
const SHAPES: Record<string, [number, number, number]> = {
  phone: [0.3, 0.14, 0.56], tablet: [0.5, 0.14, 0.46], laptop: [0.6, 0.46, 0.14], desktop: [0.34, 0.6, 0.62], tv: [0.78, 0.14, 0.52], router: [0.72, 0.5, 0.18], server: [0.6, 0.6, 0.6],
  printer: [0.64, 0.54, 0.34], camera: [0.26, 0.26, 0.42], speaker: [0.36, 0.36, 0.56], console: [0.64, 0.4, 0.2], smart: [0.32, 0.32, 0.24], other: [0.44, 0.44, 0.3],
};
const v = (n: string) => `var(--${n})`;
const mix = (c: string, w: "black" | "white", p: number) => `color-mix(in oklab, ${c}, ${w} ${p}%)`;
const pts = (list: P2[]) => list.map((p) => p.map((n) => n.toFixed(1)).join()).join(" ");
const cut = (s: string) => (s.length > 15 ? s.slice(0, 14) + "…" : s);

/** Towers at the back on cells of 2 by 2, small things in rows in front, on a floor as square as it goes. */
function plan(things: Thing[], order: string[]): { n: number; m: number; at: Placed[] } {
  const big = things.filter((t) => t.tower).sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id)), small = things.filter((t) => !t.tower);
  const side = Math.ceil(Math.sqrt(big.length * 4 + small.length));
  const n = Math.max(2, big.length ? Math.max(2 * Math.ceil(Math.sqrt(big.length)), 2 * Math.ceil(side / 2)) : side);
  const per = Math.floor(n / 2), rows = Math.ceil(big.length / per) * 2;
  const cells = big.map((_, i): P2 => [(i % per) * 2, Math.floor(i / per) * 2]).sort((a, b) => a[0] + a[1] - b[0] - b[1] || b[0] - a[0]);
  const at: Placed[] = big.map((t, i) => {
    const w = t.hub ? 1.4 : 1.2;
    return { ...t, x: cells[i][0] + 1 - w / 2, y: cells[i][1] + 1 - w / 2, w, l: w, h: t.on ? 0.55 + ((t.load ?? 0) / 100) * 2.1 : 0.35 };
  });
  small.forEach((t, i) => {
    const [w, l, h] = SHAPES[t.type ?? "other"] ?? SHAPES.other;
    at.push({ ...t, x: (i % n) + 0.5 - w / 2, y: rows + Math.floor(i / n) + 0.5 - l / 2, w, l, h });
  });
  return { n, m: Math.max(2, rows + Math.ceil(small.length / n)), at };
}

export function Scene({ floors, onPick, label, listed }: { floors: Floor[]; onPick: (id: string) => void; label: string; listed?: boolean }) {
  const box = useRef<HTMLDivElement>(null);
  const [W, setW] = useState(0);
  // The busiest stand at the back, where they hide nobody. Places are given once, so nothing jumps about.
  const order = useRef<string[]>([]);
  order.current.push(...floors.flatMap((f) => f.things).filter((t) => t.tower && !order.current.includes(t.id)).sort((a, b) => Number(b.on) - Number(a.on) || (b.load ?? 0) - (a.load ?? 0)).map((t) => t.id));
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const seen = new ResizeObserver(() => setW(Math.round(el.clientWidth)));
    seen.observe(el);
    return () => seen.disconnect();
  }, []);
  const shown = floors.filter((f) => f.things.length);
  return <div class="scene" ref={box}>{W > 0 && shown.length > 0 && draw(shown, W, onPick, label, !!listed, order.current)}</div>;
}

function draw(floors: Floor[], W: number, onPick: (id: string) => void, label: string, listed: boolean, order: string[]) {
  const plans = floors.map((f) => ({ ...f, ...plan(f.things, order) }));
  const span = (p: { n: number; m: number }) => (p.n + p.m) * COS;
  const total = plans.reduce((a, p) => a + span(p), 0), gap = 28;
  let s = Math.min(48, (W - 24 - gap * (plans.length - 1)) / total);
  const stacked = plans.length > 1 && s < 30;
  if (stacked) s = Math.min(48, (W - 12) / Math.max(...plans.map(span)));
  const cx = COS * s, cy = s / 2;
  const tall = (p: { at: Placed[] }) => Math.max(0.6, ...p.at.map((t) => t.h)) * s;
  let left = (W - total * s - gap * (plans.length - 1)) / 2, down = 0;
  const deep = Math.max(...plans.map((p) => (p.n + p.m) * cy));
  const org = plans.map((p): P2 => {
    const depth = (p.n + p.m) * cy;
    if (stacked) {
      const o: P2 = [(W - span(p) * s) / 2 + p.m * cx, down + tall(p) + 30];
      down = o[1] + depth + 26;
      return o;
    }
    const o: P2 = [left + p.m * cx, (deep - depth) / 2];
    left += span(p) * s + gap;
    return o;
  });
  const at = (f: number, x: number, y: number, z = 0): P2 => [org[f][0] + (x - y) * cx, org[f][1] + (x + y) * cy - z * s];
  const poly = (list: P2[], fill: string, more: JSX.IntrinsicElements["polygon"] = {}) => <polygon points={pts(list)} fill={fill} {...more} />;
  // One solid: the top is lit, the left side is in half shade, the right side in full shade.
  const block = (f: number, x: number, y: number, w: number, l: number, z: number, h: number, c: string) => {
    const t = z + h, p = (a: number, b: number, k: number) => at(f, a, b, k);
    return (
      <>
        {poly([p(x, y + l, t), p(x + w, y + l, t), p(x + w, y + l, z), p(x, y + l, z)], mix(c, "black", 16))}
        {poly([p(x + w, y + l, t), p(x + w, y, t), p(x + w, y, z), p(x + w, y + l, z)], mix(c, "black", 36))}
        {poly([p(x, y, t), p(x + w, y, t), p(x + w, y + l, t), p(x, y + l, t)], mix(c, "white", 9), { stroke: v("hi3"), "stroke-opacity": 0.55 })}
      </>
    );
  };
  const line = (a: P2, b: P2, stroke: string, width: number) => <path d={`M${pts([a])}L${pts([b])}`} stroke={stroke} stroke-width={width} stroke-linecap="round" />;
  const cable = (list: P2[]) => {
    const d = `M${list.map((p) => pts([p])).join("L")}`;
    return (
      <g fill="none" stroke-linejoin="round" stroke-linecap="round">
        <path d={d} stroke={v("side3")} stroke-width="6" opacity="0.55" transform="translate(0 2)" />
        <path d={d} stroke={v("wire")} stroke-width="3" />
      </g>
    );
  };
  const floor = (p: (typeof plans)[number], f: number) => {
    const { n, m } = p, [fx, fy] = at(f, 0, m, -EDGE);
    return (
      <g key={p.key}>
        <g opacity="0.55" filter="url(#sc-blur)">{poly([at(f, 0.2, 0.2, -0.9), at(f, n + 0.2, 0.2, -0.9), at(f, n + 0.2, m + 0.2, -0.9), at(f, 0.2, m + 0.2, -0.9)], v("cast3"))}</g>
        {block(f, 0, 0, n, m, -EDGE, EDGE, v("floor"))}
        {Array.from({ length: n - 1 }, (_, i) => line(at(f, i + 1, 0), at(f, i + 1, m), v("grid"), 1))}
        {Array.from({ length: m - 1 }, (_, i) => line(at(f, 0, i + 1), at(f, n, i + 1), v("grid"), 1))}
        <text class="sc-where" transform={`matrix(.866 .5 0 1 ${fx + 10} ${fy + s * 0.42 + 6})`}>{p.label}</text>
      </g>
    );
  };
  // The VPN: laid on the floor from OpsDesk's server to the others, and through the air to another floor.
  const home = plans.findIndex((p) => p.at.some((t) => t.hub));
  const mid = (t: Placed): P2 => [t.x + t.w / 2, t.y + t.l / 2];
  const wires: JSX.Element[] = [];
  if (home >= 0) {
    const hc = mid(plans[home].at.find((t) => t.hub)!);
    for (const t of plans[home].at) if (t.tower && !t.hub) wires.push(cable([at(home, ...hc), at(home, mid(t)[0], hc[1]), at(home, ...mid(t))]));
    plans.forEach((p, f) => {
      if (f === home || !p.at.some((t) => t.tower)) return;
      const from = at(home, plans[home].n, hc[1]);
      const land: P2 = stacked ? [1, 0] : [0, 1];
      const to = at(f, ...land);
      wires.push(cable([at(home, ...hc), from]));
      for (const t of p.at) if (t.tower) wires.push(cable([to, stacked ? at(f, 1, mid(t)[1]) : at(f, mid(t)[0], 1), at(f, ...mid(t))]));
      const top: P2 = [(from[0] + to[0]) / 2, Math.min(from[1], to[1]) - (stacked ? 4 : 36)];
      wires.push(<path d={`M${pts([from])}Q${pts([top])} ${pts([to])}`} fill="none" stroke={v("wire")} stroke-width="3" stroke-dasharray="2 8" stroke-linecap="round" />);
    });
  }
  const pins: { t: Thing; x: number; y: number; w: number; top: number }[] = [];
  const shade = (t: Placed, f: number) => poly([at(f, t.x + 0.1, t.y + 0.1), at(f, t.x + t.w + 0.4 * t.h, t.y + 0.1), at(f, t.x + t.w + 0.4 * t.h, t.y + t.l + 0.3 * t.h), at(f, t.x + 0.1, t.y + t.l + 0.3 * t.h)], v("cast3"), { key: t.id });
  const thing = (t: Placed, f: number) => {
    const c = !t.on ? v("tower-off") : t.fresh ? v("warn") : t.tower ? (t.hub ? v("tower-hub") : v("tower")) : v("thing");
    const F = (u: number, z: number) => at(f, t.x + u * t.w, t.y + t.l, z), G = (z: number) => at(f, t.x + t.w, t.y + t.l * 0.8, z);
    const led = at(f, t.x + t.w * 0.78, t.y + t.l * 0.78, t.h), top = at(f, t.x + t.w / 2, t.y + t.l / 2, t.h);
    const tone = t.on ? v(t.tone === "bad" || t.tone === "warn" ? t.tone : "ok") : v("edge");
    if (t.tower || t.fresh) {
      const w = cut(t.name).length * 7.3 + 32;
      pins.push({ t, x: Math.min(W - w / 2 - 2, Math.max(w / 2 + 2, top[0])), y: top[1] - s * 0.3 - 26, w, top: top[1] });
    }
    const vents: number[] = [];
    for (let z = 0.2; z < t.h - 0.28; z += 0.2) vents.push(z);
    const act = listed ? { "aria-hidden": true as const } : { role: "button" as const, tabindex: 0, "aria-label": `${t.name}, ${t.on ? `processor ${Math.round(t.load ?? 0)}%` : "not reachable"}` };
    return (
      <g key={t.id} class={t.tower ? "sc-t" : "sc-t small"} {...act} onClick={() => onPick(t.id)} onKeyDown={(e: KeyboardEvent) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), onPick(t.id))}>
        <title>{t.name}</title>
        {!t.tower && <g opacity="0.45">{shade(t, f)}</g>}
        <g class="sc-body">
          {t.hub && block(f, t.x - 0.2, t.y - 0.2, t.w + 0.4, t.l + 0.4, 0, 0.2, c)}
          {block(f, t.x, t.y, t.w, t.l, 0, t.h, c)}
          {t.tower && t.on && (
            <>
              {vents.map((z) => line(F(0.14, z), F(0.72, z), mix(c, "black", 52), s * 0.07))}
              {line(G(0.16), G(t.h - 0.16), mix(c, "black", 62), s * 0.13)}
              {line(G(0.16), G(0.16 + ((t.h - 0.32) * (t.mem ?? 0)) / 100), v("wire"), s * 0.07)}
            </>
          )}
          {t.tower && (
            <>
              <ellipse cx={led[0]} cy={led[1]} rx={s * 0.32} ry={s * 0.18} fill={tone} opacity="0.28" />
              <ellipse cx={led[0]} cy={led[1]} rx={s * 0.15} ry={s * 0.087} fill={tone} />
            </>
          )}
        </g>
      </g>
    );
  };
  const solids = plans.flatMap((p, f) => [...p.at].sort((a, b) => a.x + a.w / 2 + a.y + a.l / 2 - (b.x + b.w / 2 + b.y + b.l / 2)).map((t) => thing(t, f)));
  // Names stay readable: the ones further back move up until nothing is in the way.
  const set: typeof pins = [];
  for (const p of [...pins].sort((a, b) => b.top - a.top)) {
    for (let i = 0; i < 12; i++) {
      const hit = set.find((o) => Math.abs(o.x - p.x) < (o.w + p.w) / 2 + 4 && Math.abs(o.y - p.y) < 30);
      if (!hit) break;
      p.y = hit.y - 30;
    }
    set.push(p);
  }
  const floorTop = Math.min(...plans.map((_, f) => at(f, 0, 0)[1])), floorEnd = Math.max(...plans.map((p, f) => at(f, p.n, p.m, -EDGE)[1]));
  const y0 = Math.min(floorTop, ...set.map((p) => p.y), ...plans.flatMap((p, f) => p.at.map((t) => at(f, t.x, t.y, t.h)[1]))) - 8, H = Math.ceil(floorEnd + s * 0.7 + 16 - y0);
  const blurId = `sc-blur-${useId().replace(/[^a-zA-Z0-9_-]/g, "")}`;
  return (
    <svg viewBox={`0 ${Math.floor(y0)} ${W} ${H}`} height={H} role="group" aria-label={label}>
      <defs><filter id={blurId} x="-40%" y="-40%" width="180%" height="180%"><feGaussianBlur stdDeviation="7" /></filter></defs>
      {plans.map(floor)}
      {wires}
      <g opacity="0.7" filter={`url(#${blurId})`}>{plans.flatMap((p, f) => p.at.filter((t) => t.tower).map((t) => shade(t, f)))}</g>
      {solids}
      {set.map((p) => (
        <g key={p.t.id} class={`sc-pin${p.t.fresh ? " fresh" : ""}`} aria-hidden="true" onClick={() => onPick(p.t.id)}>
          <path d={`M${p.x} ${p.y + 26}V${p.top}`} />
          <rect x={p.x - p.w / 2} y={p.y} width={p.w} height="26" rx="8" />
          <circle cx={p.x - p.w / 2 + 13} cy={p.y + 13} r="4.5" fill={p.t.on ? v(p.t.fresh ? "warn" : p.t.tone === "bad" || p.t.tone === "warn" ? p.t.tone : "ok") : v("edge")} />
          <text x={p.x - p.w / 2 + 24} y={p.y + 17.5}>{cut(p.t.name)}</text>
        </g>
      ))}
    </svg>
  );
}

/** How full something is, as a glass with liquid in it. */
export function Tank({ id, pct, tone }: { id: string; pct: number; tone: Tone }) {
  const safeId = `tk-${id.replace(/[^a-zA-Z0-9_-]/g, "_")}-${useId().replace(/[^a-zA-Z0-9_-]/g, "")}`;
  const c = v(tone === "bad" || tone === "warn" ? tone : "wire"), top = 20, H = 104, y = top + H * (1 - Math.max(2, Math.min(100, pct)) / 100), r = 13;
  const wall = `M11 ${top}V${top + H}A39 ${r} 0 0 0 89 ${top + H}V${top}`;
  return (
    <svg viewBox="0 0 100 146" aria-hidden="true">
      <defs>
        <linearGradient id={safeId}>
          <stop offset="0" stop-color={mix(c, "black", 34)} /><stop offset=".3" stop-color={mix(c, "white", 24)} /><stop offset=".6" stop-color={c} /><stop offset="1" stop-color={mix(c, "black", 46)} />
        </linearGradient>
      </defs>
      <ellipse cx="50" cy={top + H + 7} rx="46" ry={r + 2} fill={v("cast3")} />
      <path d={`${wall}Z`} fill={v("glass")} />
      <path d={`M11 ${y}V${top + H}A39 ${r} 0 0 0 89 ${top + H}V${y}Z`} fill={`url(#${safeId})`} />
      <ellipse cx="50" cy={y} rx="39" ry={r} fill={mix(c, "white", 38)} />
      <path d={wall} fill="none" stroke={v("hi3")} stroke-width="1.5" />
      <ellipse cx="50" cy={top} rx="39" ry={r} fill={v("glass")} fill-opacity="0.35" stroke={v("hi3")} stroke-width="1.5" />
      <path d={`M20 ${top + 14}V${top + H - 8}`} stroke="white" stroke-opacity="0.35" stroke-width="4" stroke-linecap="round" />
    </svg>
  );
}
