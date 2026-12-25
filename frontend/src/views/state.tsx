// The one way a device's state is shown, everywhere.
import { ago, duration } from "../format";
import type { Device } from "../types";

export function stateText(d: Device): string {
  const s = d.state;
  switch (s.key) {
    case "waiting":
      return "Added, first sample within a minute";
    case "down":
      return `Unreachable for ${duration(s.since)}${s.detail ? `: ${s.detail}` : ""}`;
    case "stale":
      return `Last check-in ${ago(s.since)}`;
    case "warning":
      return s.detail ? `Over its limit: ${s.detail}` : "Over a limit";
    case "online":
      return `Connected, handshake ${ago(s.since)}`;
    case "offline":
      return `Last seen ${ago(s.since)}`;
    default:
      return "";
  }
}

export function StatePill({ d }: { d: Device }) {
  return (
    <span class={`pill tone-${d.state.tone}`} title={stateText(d)}>
      {d.state.label}
    </span>
  );
}

/** A thin bar for a percentage (an SVG attribute, since the CSP allows no inline styles). */
export function Meter({ pct }: { pct: number }) {
  const w = Math.max(0, Math.min(100, pct));
  return (
    <svg class="meter" viewBox="0 0 100 4" preserveAspectRatio="none" aria-hidden="true">
      <rect class="meter-track" x="0" y="0" width="100" height="4" rx="2" />
      <rect class="meter-fill" x="0" y="0" width={w} height="4" rx="2" />
    </svg>
  );
}
