// Small pieces shared by the board: status text, meter cell, per-panel error.
import { RefreshCw } from "lucide-preact";
import type { Metric, Tone } from "../../types";

export const toneClass = (t: Tone): string => (t === "ok" || t === "warn" || t === "bad" ? t : "idle");

export function St({ tone, children }: { tone: Tone; children: string }) {
  return <span class={`st ${toneClass(tone)}`}>{children}</span>;
}

/** A bar and a number. Bar width is an SVG attribute, so the strict CSP stays happy. */
export function MeterCell({ m }: { m: Metric | undefined | null }) {
  if (!m) return <span class="s">—</span>;
  const w = Math.max(0, Math.min(100, m.value));
  return (
    <span class={`m num ${toneClass(m.tone)}`}>
      <i>
        <svg viewBox="0 0 100 5" preserveAspectRatio="none" aria-hidden="true">
          <rect class="mf" x="0" y="0" width={w} height="5" />
        </svg>
      </i>
      <span class="r">{m.label}</span>
    </span>
  );
}

/** One panel failing shows this in place of its content; the rest of the page keeps working. */
export function PanelError({ what, message, retry }: { what: string; message: string; retry: () => void }) {
  return (
    <div class="err" role="alert">
      <span>
        {what} did not load: {message}
      </span>
      <button type="button" class="bt" onClick={retry}>
        <RefreshCw size={15} aria-hidden="true" /> &nbsp;Try again
      </button>
    </div>
  );
}
