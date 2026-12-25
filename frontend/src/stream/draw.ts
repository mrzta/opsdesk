import type { StreamRibbon } from "./data";
import { ribbonTone, brokenRibbon } from "./data";

export type Particle = { phase: number; offset: number; speed: number };
export type DrawRibbon = {
  ribbon: StreamRibbon;
  y: number;
  width: number;
  brightness: number;
  flow: number; // how far its particles have travelled
  particles: Particle[];
};

export type DrawLayout = {
  w: number;
  h: number;
  gateX: number;
  rightX: number;
  top: number;
  bottom: number;
  bandY: number; // the middle of the band into the server
  bandMax: number;
  small: boolean;
  laneYs: number[];
};

export type StreamColours = {
  back: string;
  text: string;
  soft: string;
  line: string;
  lift: string;
  accent: string;
  onAccent: string;
  good: string;
  warn: string;
  bad: string;
  idle: string;
};

export function makeDrawRibbons(ribbons: StreamRibbon[], old: Map<string, DrawRibbon>): DrawRibbon[] {
  return ribbons.map((ribbon) => {
    const found = old.get(ribbon.device.id);
    if (found) {
      found.ribbon = ribbon;
      return found;
    }
    let seed = 0;
    for (const char of ribbon.device.id) seed = (seed * 31 + char.charCodeAt(0)) >>> 0;
    const item: DrawRibbon = {
      ribbon,
      y: 0,
      width: 2,
      brightness: 1,
      flow: 0,
      particles: Array.from({ length: 34 }, (_, n) => {
        return {
          phase: (seed % 97 / 97 + n * 0.61803398875) % 1,
          offset: ((n * 37 + seed % 101) % 101) / 50 - 1,
          speed: 0.7 + ((n * 13 + seed % 9) % 10) / 10,
        };
      }),
    };
    old.set(ribbon.device.id, item);
    return item;
  });
}

export function fitCanvas(canvas: HTMLCanvasElement, w: number, h: number): CanvasRenderingContext2D | null {
  const ctx = canvas.getContext("2d");
  if (!ctx) return null;
  const dpr = Math.min(2, window.devicePixelRatio || 1);
  const pw = Math.round(w * dpr);
  const ph = Math.round(h * dpr);
  if (canvas.width !== pw || canvas.height !== ph) {
    canvas.width = pw;
    canvas.height = ph;
  }
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return ctx;
}

/** Lanes for the names on the right; the band runs through the free strip of the left column. */
export function laneLayout(w: number, h: number, laneCount: number, free?: [number, number], compact = false): DrawLayout {
  const small = w < 700;
  const top = 8;
  const bottom = h - 112;
  const rightX = compact ? w * 0.46 : w - (small ? 178 : Math.min(300, Math.max(190, w * 0.27)));
  const laneYs = Array.from({ length: laneCount }, (_, index) =>
    top + (index + 0.5) * (bottom - top) / Math.max(1, laneCount),
  );
  return {
    w,
    h,
    gateX: w * (compact ? 0.13 : 0.42),
    rightX,
    top,
    bottom,
    bandY: free ? (free[0] + free[1]) / 2 : (top + bottom) / 2,
    bandMax: free ? Math.max(24, Math.min(170, (free[1] - free[0]) / 1.6)) : 120,
    small,
    laneYs,
  };
}

function curve(ctx: CanvasRenderingContext2D, x0: number, y0: number, x1: number, y1: number) {
  const middle = (x0 + x1) / 2;
  ctx.bezierCurveTo(middle, y0, middle, y1, x1, y1);
}

function point(x0: number, y0: number, x1: number, y1: number, p: number): [number, number] {
  const q = 1 - p;
  const middle = (x0 + x1) / 2;
  return [
    q * q * q * x0 + 3 * q * q * p * middle + 3 * q * p * p * middle + p * p * p * x1,
    q * q * q * y0 + 3 * q * q * p * y0 + 3 * q * p * p * y1 + p * p * p * y1,
  ];
}

export function trafficAt(ribbon: StreamRibbon, hourIndex: number): number {
  if (!ribbon.history || ribbon.history.missing[hourIndex]) return 0;
  return ribbon.history.points[hourIndex] || 0;
}

function toneColour(tone: "ok" | "warn" | "bad" | "idle", css: StreamColours): string {
  if (tone === "bad") return css.bad;
  if (tone === "warn") return css.warn;
  if (tone === "idle") return css.idle;
  return css.good;
}

export function drawStream(
  ctx: CanvasRenderingContext2D,
  layout: DrawLayout,
  ribbons: DrawRibbon[],
  chosenHour: number,
  elapsed: number,
  dt: number,
  reduced: boolean,
  selectedId: string,
  aggregate: number[],
  aggregateMissing: boolean[],
  css: StreamColours,
  liveRates: Record<string, number>,
  timeLabels: string[],
  moreCount: number,
) {
  const { w, h, gateX, rightX, top, bottom, laneYs } = layout;
  const hourIndex = Math.floor(chosenHour);
  ctx.clearRect(0, 0, w, h);
  const centerY = layout.bandY;
  // Bytes per second, live or the average of the chosen hour.
  const traffic = ribbons.map(({ ribbon }) =>
    hourIndex >= 24 ? liveRates[ribbon.device.id] ?? trafficAt(ribbon, 23) / 3600 : trafficAt(ribbon, hourIndex) / 3600,
  );
  // Wider with more traffic, but a quiet device next to a busy one stays visible.
  // A replayed hour is measured against the busiest hour of that day, so the day visibly swells and calms down.
  let busiest = hourIndex >= 24 ? 125000 : 1;
  if (hourIndex >= 24) busiest = Math.max(busiest, ...traffic);
  else for (const { ribbon } of ribbons) for (const bytes of ribbon.history?.points ?? []) busiest = Math.max(busiest, bytes / 3600);
  let targetWidths = traffic.map((bytes) => 2 + Math.sqrt(bytes / busiest) * 46);
  const wide = targetWidths.reduce((sum, width) => sum + width, 0);
  if (wide > layout.bandMax) targetWidths = targetWidths.map((width) => Math.max(1.5, width * layout.bandMax / wide));
  let ribbonTotal = 0;
  let laneIndex = 0;
  for (let index = 0; index < ribbons.length; index++) {
    const item = ribbons[index];
    const target = targetWidths[index];
    item.width += (target - item.width) * (reduced ? 1 : 0.08);
    ribbonTotal += item.width;
    if (!reduced) item.flow += dt * (0.05 + item.width / 48 * 0.22);
  }
  ribbonTotal = Math.max(8, ribbonTotal);
  if (moreCount > 0) ribbonTotal += 2;

  ctx.fillStyle = css.line;
  ctx.beginPath();
  ctx.moveTo(0, centerY - ribbonTotal * 0.8);
  curve(ctx, 0, centerY - ribbonTotal * 0.8, gateX, centerY - ribbonTotal / 2);
  ctx.lineTo(gateX, centerY + ribbonTotal / 2);
  curve(ctx, gateX, centerY + ribbonTotal / 2, 0, centerY + ribbonTotal * 0.8);
  ctx.fill();

  let edge = centerY - ribbonTotal / 2;
  for (let index = 0; index < ribbons.length; index++, laneIndex++) {
    const item = ribbons[index];
    const targetY = laneYs[laneIndex] ?? centerY;
    if (!item.y) item.y = targetY;
    item.y += (targetY - item.y) * (reduced ? 1 : 0.1);
    const lineY = item.y;
    const half = item.width / 2;
    const offset = edge + half;
    const endWidth = selectedId === item.ribbon.device.id
      ? Math.min((bottom - top) / Math.max(1, ribbons.length) * 0.36, half * 2.6 + 10)
      : half;
    const targetBrightness = selectedId && selectedId !== item.ribbon.device.id ? 0.28 : 1;
    item.brightness += (targetBrightness - item.brightness) * (reduced ? 1 : 0.1);
    ctx.globalAlpha = item.brightness;
    const tone = ribbonTone(item.ribbon);
    const color = toneColour(tone, css);
    ctx.fillStyle = color;
    ctx.strokeStyle = color;
    if (brokenRibbon(item.ribbon)) {
      ctx.lineWidth = 2.5;
      ctx.setLineDash([9, 11]);
      ctx.lineDashOffset = reduced ? 0 : -elapsed * 14;
      ctx.beginPath();
      ctx.moveTo(gateX, offset);
      curve(ctx, gateX, offset, rightX, lineY);
      ctx.stroke();
      ctx.setLineDash([]);
      const [crossX, crossY] = point(gateX, offset, rightX, lineY, 0.62);
      ctx.fillStyle = css.back;
      ctx.beginPath();
      ctx.arc(crossX, crossY, 17, 0, Math.PI * 2);
      ctx.fill();
      ctx.strokeStyle = color;
      ctx.lineWidth = 4;
      ctx.beginPath();
      ctx.moveTo(crossX - 8, crossY - 8);
      ctx.lineTo(crossX + 8, crossY + 8);
      ctx.moveTo(crossX + 8, crossY - 8);
      ctx.lineTo(crossX - 8, crossY + 8);
      ctx.stroke();
    } else {
      ctx.globalAlpha *= 0.32;
      ctx.beginPath();
      ctx.moveTo(gateX, offset - half);
      curve(ctx, gateX, offset - half, rightX, lineY - endWidth);
      ctx.lineTo(rightX, lineY + endWidth);
      curve(ctx, rightX, lineY + endWidth, gateX, offset + half);
      ctx.fill();
      ctx.globalAlpha = item.brightness;
      const count = traffic[index] <= 0 ? 1 : Math.max(3, Math.min(34, Math.round(3 + item.width / 48 * 31)));
      for (let n = 0; n < count; n++) {
        const particle = item.particles[n % item.particles.length];
        const p = (particle.phase + item.flow * particle.speed) % 1;
        const [px, py] = point(gateX, offset, rightX, lineY, p);
        ctx.beginPath();
        ctx.arc(px, py + particle.offset * (half + (endWidth - half) * p) * 0.8, 1 + particle.speed * 0.8, 0, Math.PI * 2);
        ctx.fill();
      }
    }
    edge += item.width;
  }
  if (moreCount > 0) {
    const lineY = laneYs[laneIndex] ?? centerY;
    const offset = edge + 1;
    ctx.globalAlpha = 0.6;
    ctx.fillStyle = css.idle;
    ctx.beginPath();
    ctx.moveTo(gateX, offset - 1);
    curve(ctx, gateX, offset - 1, rightX, lineY - 1);
    ctx.lineTo(rightX, lineY + 1);
    curve(ctx, rightX, lineY + 1, gateX, offset + 1);
    ctx.fill();
  }
  ctx.globalAlpha = 1;

  ctx.fillStyle = css.text;
  ctx.beginPath();
  ctx.roundRect(gateX - 7, centerY - ribbonTotal / 2 - 16, 14, ribbonTotal + 32, 7);
  ctx.fill();
  ctx.font = '700 18px "Bahnschrift", "Segoe UI", sans-serif';
  ctx.textAlign = "center";
  ctx.fillText("VPN", gateX, centerY + ribbonTotal / 2 + 42);

  const by = h - 22;
  const bh = 58;
  let timelineMax = 0;
  for (let index = 0; index < 24; index++) {
    if (!aggregateMissing[index]) timelineMax = Math.max(timelineMax, aggregate[index] || 0);
  }
  if (!timelineMax) return; // no history (yet): no timeline
  const hill = () => {
    ctx.beginPath();
    ctx.moveTo(0, by);
    const at = (index: number) => by - (timelineMax > 0 && !aggregateMissing[index] ? (aggregate[index] || 0) / timelineMax * bh : 0);
    ctx.lineTo(0, at(0));
    for (let index = 0; index < 24; index++) {
      const x = (index + 0.5) / 24 * w;
      const next = index < 23 ? (index + 1) / 24 * w : w;
      ctx.quadraticCurveTo(x, at(index), next, index < 23 ? (at(index) + at(index + 1)) / 2 : at(23));
    }
    ctx.lineTo(w, by);
    ctx.closePath();
  };
  hill();
  ctx.fillStyle = css.line;
  ctx.fill();

  hill();
  ctx.save();
  ctx.clip();
  ctx.beginPath();
  ctx.rect(0, 0, chosenHour === 24 ? w : chosenHour / 24 * w, h);
  ctx.clip();
  ctx.fillStyle = css.accent;
  ctx.globalAlpha = 0.28;
  ctx.fillRect(0, 0, w, h);
  ctx.restore();
  ctx.globalAlpha = 1;

  const hx = Math.max(8, Math.min(w - 8, chosenHour / 24 * w));
  ctx.fillStyle = css.text;
  ctx.fillRect(hx - 2, by - bh - 14, 4, bh + 14);
  ctx.beginPath();
  ctx.arc(hx, by - bh - 14, 8, 0, Math.PI * 2);
  ctx.fill();
  ctx.font = '500 13px "Bahnschrift", "Segoe UI", sans-serif';
  ctx.fillStyle = css.soft;
  const step = layout.small ? 6 : 3;
  for (let index = 0; index < 24; index += step) {
    ctx.textAlign = index === 0 ? "left" : "center";
    ctx.fillText(timeLabels[index] || `${String(index).padStart(2, "0")}:00`, index / 24 * w + (index === 0 ? 6 : 0), h - 6);
  }
}
