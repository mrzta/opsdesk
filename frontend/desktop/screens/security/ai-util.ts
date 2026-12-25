// Small helpers for Fix with AI: remembering a plan and reading a running step's state.
import type { AiApplyResult, AiPlanResult } from "../../../src/views/security/data";

export function savePlan(key: string, next: AiPlanResult, nextTicked?: number[]) {
  try {
    localStorage.setItem(
      key,
      JSON.stringify({
        plan: next,
        ticked: nextTicked ?? next.steps.filter((step) => step.default_ticked).map((step) => step.number),
      }),
    );
  } catch {
    /* private mode */
  }
}

export function stepStatus(
  ticked: number[],
  result: AiApplyResult | null,
  live: string,
  step: { number: number; what: string },
): string {
  if (!ticked.includes(step.number)) return "Not ticked";
  const done = result?.results.find((r) => r.number === step.number);
  if (done) return done.ok ? "Done" : "Failed";
  if (result) return "Not done";
  const match = live.match(/^Step\s+(\d+)\s+of\s+\d+\s*:\s*(.*)$/i);
  if (!match) return "Waiting";
  const number = Number(match[1]);
  const detail = match[2].trim();
  if (number === step.number) {
    if (/^Done$/i.test(detail)) return "Done";
    if (/^Failed$/i.test(detail)) return "Failed";
    return "Working";
  }
  if (/^Failed$/i.test(detail) && step.number > number) return "Not done";
  if (number > step.number) return "Done";
  return "Waiting";
}
