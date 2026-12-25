// Fix with AI: make a plan, tick the steps, watch them run and undo a step.
import { useCallback, useEffect, useState } from "preact/hooks";
import { usePoll } from "../../../src/poll";
import { call } from "../../../src/api";
import { ask } from "../../../src/modal";
import { onStream } from "../../../src/store";
import type { AiApplyResult, AiPlanResult, FixResult } from "../../../src/views/security/data";
import { errText } from "../../pieces";
import { savePlan, stepStatus } from "./ai-util";

type Phase = "loading" | "plan" | "running" | "finished" | "error" | "expired";
type Reload = () => Promise<void> | void;

function AiServerDialog({
  hostId,
  reload,
  close,
}: {
  hostId: string;
  reload: Reload;
  close: (v?: void) => void;
}) {
  const storageKey = `opsdesk-ai-server-plan:${hostId}`;
  const [phase, setPhase] = useState<Phase>("loading");
  const [plan, setPlan] = useState<AiPlanResult | null>(null);
  const [ticked, setTicked] = useState<number[]>([]);
  const [result, setResult] = useState<AiApplyResult | null>(null);
  const [job, setJob] = useState("");
  const [live, setLive] = useState("");
  const [error, setError] = useState("");
  const [applying, setApplying] = useState(false);
  const [undoing, setUndoing] = useState(0);
  const [undone, setUndone] = useState<Record<number, string>>({});

  async function undoStep(number: number, what: string) {
    setUndoing(number);
    setError("");
    try {
      const r = await call<FixResult>("security.fix_undo", { host_id: hostId, what });
      setUndone((old) => ({ ...old, [number]: r.message || "Undone." }));
    } catch (e) {
      setError(errText(e));
    } finally {
      setUndoing(0);
    }
  }

  async function makePlan() {
    setPhase("loading");
    setError("");
    setPlan(null);
    setResult(null);
    setLive("");
    try {
      const next = await call<AiPlanResult>("security.ai_plan", { host_id: hostId });
      setPlan(next);
      if (!next.ready) {
        setError(next.reason || "Fix with AI is not available.");
        setPhase("error");
        return;
      }
      const defaults = next.steps.filter((step) => step.default_ticked).map((step) => step.number);
      setTicked(defaults);
      savePlan(storageKey, next, defaults);
      setPhase("plan");
    } catch (e) {
      setError(errText(e));
      setPhase("error");
    }
  }

  useEffect(() => {
    let stop = false;
    let saved: { plan: AiPlanResult; ticked: number[] } | null = null;
    try {
      const raw = localStorage.getItem(storageKey);
      if (raw) saved = JSON.parse(raw) as { plan: AiPlanResult; ticked: number[] };
    } catch {
      /* private mode or stale data */
    }

    if (saved?.plan?.plan_id) {
      setPlan(saved.plan);
      setTicked(
        Array.isArray(saved.ticked)
          ? saved.ticked
          : saved.plan.steps.filter((step) => step.default_ticked).map((step) => step.number),
      );
      if (saved.plan.expires_at * 1000 <= Date.now()) {
        setPhase("expired");
        return;
      }
      void call<AiApplyResult>("security.ai_apply", { plan_id: saved.plan.plan_id })
        .then((r) => {
          if (stop) return;
          if (r.job) setJob(r.job);
          if (r.results.length || r.fixed.length || r.not_fixed.length) {
            setResult(r);
            setPhase("finished");
            void reload();
          } else if (r.summary === "Fix with AI is running.") {
            setPhase("running");
          } else {
            setPhase("plan");
          }
        })
        .catch((e) => {
          if (stop) return;
          const text = errText(e);
          if (/expired|older than 15 minutes/i.test(text)) setPhase("expired");
          else {
            setError(text);
            setPhase("error");
          }
        });
    } else {
      void makePlan();
    }
    return () => {
      stop = true;
    };
  }, [hostId]);

  useEffect(() => {
    if (phase !== "finished") return;
    try {
      localStorage.removeItem(storageKey);
    } catch {
      /* private mode */
    }
  }, [phase]);

  useEffect(() => {
    if (!job) return;
    return onStream("job", (data) => {
      const next = data as { kind?: string; detail?: string };
      if (next.kind === job && next.detail) setLive(next.detail);
    });
  }, [job]);

  const planId = plan?.plan_id;
  const pollOnce = useCallback(async () => {
    if (!planId) return;
    try {
      const r = await call<AiApplyResult>("security.ai_apply", { plan_id: planId });
      if (r.job) setJob(r.job);
      if (r.results.length || r.fixed.length || r.not_fixed.length) {
        setResult(r);
        setPhase("finished");
        void reload();
      }
    } catch (e) {
      const text = errText(e);
      if (/expired|older than 15 minutes/i.test(text)) setPhase("expired");
      else setError(text);
    }
  }, [planId, reload]);
  usePoll(pollOnce, phase === "running" && !applying && !!planId, 700);

  async function applyPlan() {
    if (!plan?.plan_id || ticked.length === 0) return;
    setPhase("running");
    setApplying(true);
    setError("");
    setResult(null);
    setLive("");
    setJob(`security-ai:${plan.plan_id}`);
    try {
      const [r] = await Promise.all([
        call<AiApplyResult>("security.ai_apply", { plan_id: plan.plan_id, ticked }),
        new Promise<void>((resolve) => setTimeout(resolve, 900)),
      ]);
      setApplying(false);
      if (r.job) setJob(r.job);
      if (r.results.length || r.fixed.length || r.not_fixed.length) {
        setResult(r);
        setPhase("finished");
        void reload();
      }
    } catch (e) {
      setApplying(false);
      const text = errText(e);
      if (/expired|older than 15 minutes/i.test(text)) setPhase("expired");
      else {
        setError(text);
        setPhase("error");
      }
    }
  }

  async function checkAgain() {
    try {
      await reload();
    } catch {
      /* the overview can retry itself */
    }
    close();
  }

  return (
    <div class="se-form se-ai">
      {phase === "loading" && <p class="se-working" role="status">Reading the findings…</p>}
      {phase === "plan" && plan?.ready && (
        <>
          <strong>{plan.summary}</strong>
          <div class="se-ai-steps" aria-label="Fix with AI plan">
            {plan.steps.map((step) => (
              <label class="se-check se-ai-step" key={step.number}>
                <input
                  type="checkbox"
                  checked={ticked.includes(step.number)}
                  onChange={(e) =>
                    setTicked((old) =>
                      e.currentTarget.checked
                        ? [...old, step.number].sort((a, b) => a - b)
                        : old.filter((n) => n !== step.number),
                    )
                  }
                />
                <span>
                  <strong>{step.title}</strong>
                  {step.why && <small>{step.why}</small>}
                  {step.changes.length > 0 && (
                    <small>
                      <strong>What changes:</strong> {step.changes.join(". ")}
                    </small>
                  )}
                  {step.risks.length > 0 && (
                    <small>
                      <strong>What could go wrong:</strong> {step.risks.join(" ")}
                    </small>
                  )}
                  {!ticked.includes(step.number) && (
                    <small class="se-warn">
                      {step.what === "host_tools_remove" || step.what.startsWith("host_tools_remove:")
                        ? "Not ticked: this removes something."
                        : "Not ticked: this changes or turns something off."}
                    </small>
                  )}
                </span>
              </label>
            ))}
          </div>
          {plan.cannot_fix.length > 0 && (
            <div>
              <h3>Cannot be fixed here</h3>
              <ul class="se-ai-cannot">
                {plan.cannot_fix.map((item, i) => (
                  <li key={i}>{item}</li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}
      {phase === "running" && plan?.ready && (
        <div class="se-ai-steps" aria-label="Fix with AI running">
          {plan.steps.map((step) => {
            const status = stepStatus(ticked, result, live, step);
            return (
              <div class="se-ai-step se-ai-status" key={step.number}>
                <span class={`se-ai-state se-ai-${status.toLowerCase().replace(" ", "-")}`}>{status}</span>
                <span>
                  <strong>{step.title}</strong>
                  {!ticked.includes(step.number) && <small>Not ticked: this step was left out.</small>}
                </span>
              </div>
            );
          })}
          <p class="se-working" role="status">{live || "Waiting to start…"}</p>
        </div>
      )}
      {phase === "finished" && result && (
        <div class="se-ai-steps" aria-label="Fix with AI finished">
          <p class="se-okline" role="status">
            {result.fixed.length
              ? `Fixed ${result.fixed.length} step${result.fixed.length === 1 ? "" : "s"}${result.not_fixed.length ? `; ${result.not_fixed.length} not fixed` : ""}.`
              : "No steps were fixed."}
          </p>
          {error && <p class="se-errline" role="alert">{error}</p>}
          {result.results.map((step) => (
            <div class="se-ai-step se-ai-status" key={step.number}>
              <span class={`se-ai-state ${step.ok ? "se-ai-done" : "se-ai-failed"}`}>
                {step.ok ? "Done" : "Failed"}
              </span>
              <span>
                <strong>{step.title}</strong>
                <small>{undone[step.number] || step.message}</small>
              </span>
              {step.ok && !undone[step.number] && step.what !== "security_updates" && (
                <button
                  type="button"
                  class="dk-btn"
                  disabled={undoing > 0}
                  onClick={() => void undoStep(step.number, step.what)}
                >
                  {undoing === step.number
                    ? "Undoing…"
                    : step.what.startsWith("host_tools_remove")
                      ? "Install again"
                      : "Undo"}
                </button>
              )}
            </div>
          ))}
          {plan?.steps
            .filter((step) => ticked.includes(step.number) && !result.results.some((r) => r.number === step.number))
            .map((step) => (
              <div class="se-ai-step se-ai-status" key={step.number}>
                <span class="se-ai-state se-ai-not-done">Not done</span>
                <span>
                  <strong>{step.title}</strong>
                </span>
              </div>
            ))}
        </div>
      )}
      {phase === "error" && (
        <>
          <p class="se-errline" role="alert">{error || "The AI answer could not be used."}</p>
          <button type="button" class="dk-btn" onClick={() => void makePlan()}>
            Try again
          </button>
        </>
      )}
      {phase === "expired" && (
        <>
          <p class="se-warn" role="alert">This plan is older than 15 minutes.</p>
          <button
            type="button"
            class="dk-btn"
            onClick={() => {
              try {
                localStorage.removeItem(storageKey);
              } catch {
                /* private mode */
              }
              void makePlan();
            }}
          >
            Make a new plan
          </button>
        </>
      )}
      <div class="dk-actions">
        {phase === "plan" && (
          <>
            <button type="button" class="dk-btn primary" disabled={ticked.length === 0} onClick={() => void applyPlan()}>
              Do these {ticked.length}
            </button>
            <button type="button" class="dk-btn" onClick={() => close()}>
              Cancel
            </button>
          </>
        )}
        {phase === "running" && (
          <button type="button" class="dk-btn" onClick={() => close()}>
            Close
          </button>
        )}
        {phase === "finished" && (
          <button type="button" class="dk-btn primary" onClick={() => void checkAgain()}>
            Check again
          </button>
        )}
      </div>
    </div>
  );
}

export function openAiServer(ctx: { hostId: string; hostName: string; reload: Reload }) {
  void ask<void>(
    `Fix ${ctx.hostName} with AI`,
    (close) => <AiServerDialog hostId={ctx.hostId} reload={ctx.reload} close={close} />,
    true,
  );
}
