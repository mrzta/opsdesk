// One server's security check-up, and the finding window used from both security pages.
import { useEffect, useState } from "preact/hooks";
import { ask } from "../../modal";
import { usePlus } from "../../plus";
import { usePoll } from "../../poll";
import { Empty, Skeleton } from "../../ui";
import { Explain } from "../ask/explain";
import { errMessage, op } from "../network/common";
import { onStream, useDevices } from "../../store";
import { Outstanding } from "../updates/cves";
import { AccessPanel } from "./access";
import { Blocked, openBlockWindow } from "./crowdsec";
import {
  isSelfId, stateOf, useOverview,
  type AiApplyResult, type AiPlanResult, type Finding, type FixCheckResult, type FixResult,
  type Overview, type ServerEntry,
} from "./data";
import { failText } from "../../crash";
import { PageHead } from "../../page-head";

type Reload = () => Promise<void> | void;

type AiServerPhase = "loading" | "plan" | "running" | "finished" | "error" | "expired";

function AiServerWindow({
  hostId, reload, close,
}: {
  hostId: string;
  hostName: string;
  reload: Reload;
  close: (v?: void) => void;
}) {
  const storageKey = `opsdesk-ai-server-plan:${hostId}`;
  const [phase, setPhase] = useState<AiServerPhase>("loading");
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
    setUndoing(number); setError("");
    try {
      const r = await op<FixResult>("security.fix_undo", { host_id: hostId, what });
      setUndone((old) => ({ ...old, [number]: r.message || "Undone." }));
    } catch (e) {
      setError(failText(e));
    } finally {
      setUndoing(0);
    }
  }

  function savePlan(next: AiPlanResult, nextTicked?: number[]) {
    try {
      sessionStorage.setItem(storageKey, JSON.stringify({
        plan: next,
        ticked: nextTicked ?? next.steps.filter((step) => step.default_ticked).map((step) => step.number),
      }));
    } catch { /* private mode */ }
  }

  async function makePlan() {
    setPhase("loading");
    setError("");
    setPlan(null);
    setResult(null);
    setLive("");
    try {
      const next = await op<AiPlanResult>("security.ai_plan", { host_id: hostId });
      setPlan(next);
      if (!next.ready) {
        setError(next.reason || "Fix with AI is not available.");
        setPhase("error");
        return;
      }
      const defaults = next.steps.filter((step) => step.default_ticked).map((step) => step.number);
      setTicked(defaults);
      savePlan(next, defaults);
      setPhase("plan");
    } catch (e) {
      setError(errMessage(e));
      setPhase("error");
    }
  }

  useEffect(() => {
    let stop = false;
    let saved: { plan: AiPlanResult; ticked: number[] } | null = null;
    try {
      const raw = sessionStorage.getItem(storageKey);
      if (raw) saved = JSON.parse(raw) as { plan: AiPlanResult; ticked: number[] };
    } catch { /* private mode or stale data */ }

    if (saved?.plan?.plan_id) {
      setPlan(saved.plan);
      setTicked(Array.isArray(saved.ticked) ? saved.ticked : saved.plan.steps.filter((step) => step.default_ticked).map((step) => step.number));
      if (saved.plan.expires_at * 1000 <= Date.now()) {
        try { sessionStorage.removeItem(storageKey); } catch { /* */ }
        try { localStorage.removeItem(storageKey); } catch { /* */ }
        setPhase("expired");
        return;
      }
      void op<AiApplyResult>("security.ai_apply", { plan_id: saved.plan.plan_id }).then((r) => {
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
      }).catch((e) => {
        if (stop) return;
        const text = errMessage(e);
        if (/expired|older than 15 minutes/i.test(text)) {
          setPhase("expired");
        } else {
          setError(text);
          setPhase("error");
        }
      });
    } else {
      void makePlan();
    }
    return () => { stop = true; };
  }, [hostId]);

  // A finished plan is not kept: opening the window again makes a new one.
  useEffect(() => {
    if (phase !== "finished") return;
    try { sessionStorage.removeItem(storageKey); } catch { /* private mode */ }
    try { localStorage.removeItem(storageKey); } catch { /* private mode */ }
  }, [phase]);

  useEffect(() => {
    if (!job) return;
    return onStream("job", (data) => {
      const next = data as { kind?: string; detail?: string };
      if (next.kind === job && next.detail) setLive(next.detail);
    });
  }, [job]);

  usePoll(async () => {
    try {
      const r = await op<AiApplyResult>("security.ai_apply", { plan_id: plan!.plan_id });
      if (r.job) setJob(r.job);
      if (r.results.length || r.fixed.length || r.not_fixed.length) {
        setResult(r);
        setPhase("finished");
        void reload();
      }
    } catch (e) {
      const text = errMessage(e);
      if (/expired|older than 15 minutes/i.test(text)) setPhase("expired");
      else setError(text);
    }
  }, phase === "running" && !applying && !!plan?.plan_id, 700);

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
        op<AiApplyResult>("security.ai_apply", {
          plan_id: plan.plan_id,
          ticked,
        }),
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
      const text = errMessage(e);
      if (/expired|older than 15 minutes/i.test(text)) setPhase("expired");
      else {
        setError(text);
        setPhase("error");
      }
    }
  }

  function stepStatus(step: { number: number; what: string }) {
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

  async function checkAgain() {
    try { await reload(); } catch { /* the overview can retry itself */ }
    close();
  }

  return (
    <div class="sec-ai-window">
      {phase === "loading" && (
        <p class="s sec-working" role="status">Reading the findings…</p>
      )}
      {phase === "plan" && plan?.ready && (
        <>
          <strong>{plan.summary}</strong>
          <div class="sec-ai-steps" aria-label="Fix with AI plan">
            {plan.steps.map((step) => (
              <label class="check sec-ai-step" key={step.number}>
                <input
                  type="checkbox"
                  checked={ticked.includes(step.number)}
                  onChange={(e) => setTicked((old) => e.currentTarget.checked
                    ? [...old, step.number].sort((a, b) => a - b)
                    : old.filter((n) => n !== step.number))}
                />
                <span>
                  <strong>{step.title}</strong>
                  {step.why && <small>{step.why}</small>}
                  {step.changes.length > 0 && <small><strong>What changes:</strong> {step.changes.join(". ")}</small>}
                  {step.risks.length > 0 && <small><strong>What could go wrong:</strong> {step.risks.join(" ")}</small>}
                  {!ticked.includes(step.number) && (
                    <small class="warn-line">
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
              <ul class="sec-ai-cannot">{plan.cannot_fix.map((item, i) => <li key={i}>{item}</li>)}</ul>
            </div>
          )}
        </>
      )}
      {phase === "running" && plan?.ready && (
        <div class="sec-ai-steps" aria-label="Fix with AI running">
          {plan.steps.map((step) => {
            const status = stepStatus(step);
            return (
              <div class="sec-ai-step sec-ai-status" key={step.number}>
                <span class={`sec-ai-state sec-ai-${status.toLowerCase().replace(" ", "-")}`}>{status}</span>
                <span>
                  <strong>{step.title}</strong>
                  {!ticked.includes(step.number) && <small>Not ticked: this step was left out.</small>}
                </span>
              </div>
            );
          })}
          <p class="s sec-working" role="status">{live || "Waiting to start…"}</p>
        </div>
      )}
      {phase === "finished" && result && (
        <div class="sec-ai-finished" aria-label="Fix with AI finished">
          <p class="ok-note" role="status">
            {result.fixed.length
              ? `Fixed ${result.fixed.length} step${result.fixed.length === 1 ? "" : "s"}${result.not_fixed.length ? `; ${result.not_fixed.length} not fixed` : ""}.`
              : "No steps were fixed."}
          </p>
          {error && <p class="error" role="alert">{error}</p>}
          <div class="sec-ai-steps">
            {result.results.map((step) => (
              <div class="sec-ai-step sec-ai-status" key={step.number}>
                <span class={`sec-ai-state ${step.ok ? "sec-ai-done" : "sec-ai-failed"}`}>{step.ok ? "Done" : "Failed"}</span>
                <span>
                  <strong>{step.title}</strong>
                  <small>{undone[step.number] || step.message}</small>
                </span>
                {step.ok && !undone[step.number] && step.what !== "security_updates" && (
                  <button type="button" class="btn secondary sec-ai-undo" disabled={undoing > 0} onClick={() => void undoStep(step.number, step.what)}>
                    {undoing === step.number
                      ? "Undoing…"
                      : step.what.startsWith("host_tools_remove") ? "Install again" : "Undo"}
                  </button>
                )}
              </div>
            ))}
            {plan?.steps
              .filter((step) => ticked.includes(step.number) && !result.results.some((r) => r.number === step.number))
              .map((step) => (
                <div class="sec-ai-step sec-ai-status" key={step.number}>
                  <span class="sec-ai-state sec-ai-not-done">Not done</span>
                  <span><strong>{step.title}</strong></span>
                </div>
              ))}
          </div>
        </div>
      )}
      {(phase === "error") && (
        <>
          <p class="error" role="alert">{error || "The AI answer could not be used."}</p>
          <button type="button" class="btn" onClick={() => void makePlan()}>Try again</button>
        </>
      )}
      {phase === "expired" && (
        <>
          <p class="warn-line" role="alert">This plan is older than 15 minutes.</p>
          <button type="button" class="btn" onClick={() => {
            try { sessionStorage.removeItem(storageKey); } catch { /* private mode */ }
    try { localStorage.removeItem(storageKey); } catch { /* private mode */ }
            void makePlan();
          }}>Make a new plan</button>
        </>
      )}
      <div class="btn-row">
        {phase === "plan" && (
          <>
            <button type="button" class="btn" disabled={ticked.length === 0} onClick={() => void applyPlan()}>
              Do these {ticked.length}
            </button>
            <button type="button" class="btn secondary" onClick={() => close()}>Cancel</button>
          </>
        )}
        {phase === "running" && (
          <button type="button" class="btn secondary" onClick={() => close()}>Close</button>
        )}
        {phase === "finished" && (
          <button type="button" class="btn" onClick={() => void checkAgain()}>Check again</button>
        )}
      </div>
    </div>
  );
}

function openAiServer(ctx: { hostId: string; hostName: string; reload: Reload }) {
  void ask<void>(`Fix ${ctx.hostName} with AI`, (close) => (
    <AiServerWindow
      hostId={ctx.hostId}
      hostName={ctx.hostName}
      reload={ctx.reload}
      close={close}
    />
  ), true);
}

function FindingWindow({
  finding, hostId, hostName, reload, close,
}: {
  finding: Finding;
  hostId: string;
  hostName: string;
  reload: Reload;
  close: (v?: void) => void;
}) {
  const [busy, setBusy] = useState<"" | "check" | "fix" | "undo" | "ignore">("");
  const [check, setCheck] = useState<FixCheckResult | null>(null);
  const [result, setResult] = useState<FixResult | null>(null);
  const [undone, setUndone] = useState(false);
  const [ack, setAck] = useState(false);
  const [error, setError] = useState("");

  async function startFix() {
    if (!finding.fix) return;
    setBusy("check"); setError(""); setCheck(null); setResult(null); setUndone(false);
    try {
      setCheck(await op<FixCheckResult>("security.fix_check", { host_id: hostId, what: finding.fix }));
    } catch (e) { setError(errMessage(e)); } finally { setBusy(""); }
  }

  async function runFix() {
    if (!finding.fix || !check?.allowed) return;
    setBusy("fix"); setError("");
    try {
      setResult(await op<FixResult>("security.fix", { host_id: hostId, what: finding.fix, ack }));
    } catch (e) { setError(errMessage(e)); }
    try { await reload(); } catch { /* the page shows its own error; the reply still stands */ }
    setBusy("");
  }

  async function undoFix() {
    const what = finding.undo || finding.fix;
    if (!what) return;
    setBusy("undo"); setError("");
    try {
      const r = await op<FixResult>("security.fix_undo", { host_id: hostId, what });
      setResult(r);
      if (r.ok) setUndone(true);
    } catch (e) { setError(errMessage(e)); }
    try { await reload(); } catch { /* the page shows its own error */ }
    setBusy("");
  }

  async function toggleIgnore() {
    setBusy("ignore");
    setError("");
    try {
      await op(finding.ignored ? "security.unignore" : "security.ignore", {
        host_id: hostId,
        finding: finding.id,
      });
      await reload();
      close();
    } catch (e) {
      setError(errMessage(e));
      setBusy("");
    }
  }

  const okDone = !!result && result.ok && result.kept && !undone;
  const showPlan = !!check?.allowed && !result && !undone;
  const hostTools = (finding.fix || finding.undo || "").startsWith("host_tools_remove");
  const canUndo = okDone
    ? finding.fix !== "security_updates"
    : (!!finding.undo && !check && !result);
  const passwordOnly = check?.password_only ?? [];

  return (
    <div class="sec-finding">
      <p class="s">On {hostName}</p>
      <p class="sec-finding-detail">{finding.detail}</p>
      <h3>Why it matters</h3>
      <p>{finding.why}</p>
      <h3>How to fix it</h3>
      <p>{finding.how}</p>
      {finding.tone !== "ok" && !isSelfId(hostId) && (
        <Explain kind="sec_check" subject={`${hostId}/${finding.id}`} label="Explain this" area="security" />
      )}
      {finding.fix === "ssh_keys_only" && !okDone && (
        <p class="sec-keys-note">
          Turning off password sign-in means an SSH key will be the only way in. OpsDesk tests a new
          connection right after the change and puts the old settings back if that fails.
        </p>
      )}
      {hostTools && !okDone && (
        <p class="warn-line">
          Removing these tools loses their panel actions and guest-management features. The hosting
          provider can still reach disk and memory from outside. Nothing inside the server can prevent that.
        </p>
      )}
      {error && <p class="error" role="alert">{error}</p>}
      {check && !check.allowed && (
        <p class="warn-line" role="status">{check.reason || "OpsDesk cannot do this fix safely here."}</p>
      )}
      {showPlan && (
        <div class="sec-fix-plan">
          {check!.changes.length ? (
            <>
              <p class="s">OpsDesk will:</p>
              <ul>{check!.changes.map((c, i) => <li key={i}>{c}</li>)}</ul>
            </>
          ) : (
            <p class="s">Nothing needs changing.</p>
          )}
          {passwordOnly.length > 0 && (
            <div class="notice sec-notice">
              <strong>These accounts still sign in with a password only: {passwordOnly.join(", ")}.</strong>
              <p>Turning off password sign-in stops them signing in with a password. They need an SSH key first.</p>
              <label class="check">
                <input type="checkbox" checked={ack} onChange={(e) => setAck(e.currentTarget.checked)} />
                <span>I understand these accounts need an SSH key</span>
              </label>
            </div>
          )}
        </div>
      )}
      {result && (okDone || (result.ok && undone) ? (
        <p class="ok-note" role="status">{result.message || (undone ? "The change was undone." : "The fix is kept.")}</p>
      ) : (
        <p class="warn-line" role="status">{result.message || "The change was not kept."}</p>
      ))}
      {busy === "fix" && <p class="s sec-working" role="status">Working… This can take a few minutes; you can leave this page.</p>}
      {busy === "undo" && <p class="s sec-working" role="status">Undoing the change…</p>}
      <div class="btn-row">
        {finding.fix && !check && !result && (
          <button type="button" class="btn" disabled={busy === "check"} onClick={() => void startFix()}>
            {busy === "check"
              ? "Checking…"
              : hostTools
                ? "Remove"
                : finding.undo
                  ? "Let them in"
                  : "Fix it"}
          </button>
        )}
        {finding.fix && showPlan && (
          <button
            type="button"
            class="btn"
            disabled={busy === "fix" || !check!.changes.length || (passwordOnly.length > 0 && !ack)}
            onClick={() => void runFix()}
          >
            {busy === "fix" ? "Working…" : hostTools ? "Remove" : "Do it"}
          </button>
        )}
        {canUndo && (
          <button type="button" class="btn secondary" disabled={!!busy} onClick={() => void undoFix()}>
            {busy === "undo"
              ? "Undoing…"
              : hostTools
                ? "Install again"
                : okDone
                  ? "Undo"
                  : "Turn it off"}
          </button>
        )}
        <button type="button" class="btn secondary" disabled={busy === "ignore"} onClick={() => void toggleIgnore()}>
          {busy === "ignore" ? "Saving…" : finding.ignored ? "Count it again" : "Ignore"}
        </button>
        {!finding.ignored && <span class="s">You can bring it back.</span>}
        <button type="button" class="btn secondary" disabled={busy === "fix" || busy === "undo"} onClick={() => close()}>
          Close
        </button>
      </div>
    </div>
  );
}

export function openFinding(ctx: {
  finding: Finding;
  hostId: string;
  hostName: string;
  reload: Reload;
}) {
  void ask<void>(ctx.finding.title, (close) => (
    <FindingWindow
      finding={ctx.finding}
      hostId={ctx.hostId}
      hostName={ctx.hostName}
      reload={ctx.reload}
      close={close}
    />
  ), true);
}

function FindingRow({
  finding, hostId, hostName, reload, action,
}: {
  finding: Finding;
  hostId: string;
  hostName: string;
  reload: Reload;
  action?: preact.ComponentChildren;
}) {
  return (
    <li class="sec-check-row">
      <button
        type="button"
        class="sec-row-main"
        onClick={() => openFinding({ finding, hostId, hostName, reload })}
      >
        <span class="two">
          <strong>{finding.title}</strong>
          <small>{finding.detail}</small>
        </span>
      </button>
      {action}
    </li>
  );
}

function entryFor(data: Overview | null, hostId: string): { entry: ServerEntry | null; isSelf: boolean } {
  const isSelf = isSelfId(hostId);
  if (!data) return { entry: null, isSelf };
  if (isSelf) {
    return {
      isSelf: true,
      entry: {
        host_id: "opsdesk",
        name: "OpsDesk itself",
        findings: data.opsdesk,
        counts: data.opsdesk_counts,
        checked_at: data.updated_at,
        crowdsec: null,
        reachable: true,
        error: "",
      },
    };
  }
  return { entry: data.servers.find((s) => s.host_id === hostId) ?? null, isSelf: false };
}

export function SecurityServerView({ hostId, embedded = false }: { hostId: string; embedded?: boolean }) {
  const { data, error, reload } = useOverview();
  const { devices } = useDevices();
  const [csToken, setCsToken] = useState(0);
  const [busyFinding, setBusyFinding] = useState("");
  const [actionError, setActionError] = useState("");
  const { entry, isSelf } = entryFor(data, hostId);
  const csList = (data?.servers ?? []).filter((s) => s.crowdsec).map((s) => ({ host_id: s.host_id, name: s.name }));

  function refreshAll() {
    void reload();
    setCsToken((n) => n + 1);
  }

  usePlus(() => (
    !embedded && entry?.crowdsec
      ? [{ label: "Block an address", run: () => openBlockWindow({ servers: csList, hostId: entry.host_id, onDone: refreshAll }) }]
      : []
  ));

  async function countAgain(findingId: string) {
    if (!entry) return;
    setBusyFinding(findingId);
    setActionError("");
    try {
      await op("security.unignore", { host_id: entry.host_id, finding: findingId });
      await reload();
    } catch (e) {
      setActionError(errMessage(e));
    } finally {
      setBusyFinding("");
    }
  }

  if (!data && !error) {
    return embedded
      ? <div class="span"><Skeleton rows={5} label="Reading the security check-up" /></div>
      : <div class="board"><PageHead title="Security" status="Loading security" /><Skeleton rows={5} label="Reading the security check-up" /></div>;
  }
  if (!data) {
    const retry = <button type="button" class="btn secondary" onClick={() => void reload()}>Try again</button>;
    return embedded ? (
      <div class="span"><p class="error" role="alert">{error}</p><div class="btn-row">{retry}</div></div>
    ) : (
      <div class="board">
        <PageHead title="Security" status="Security data is not available" tone="bad" />
        <p class="error" role="alert">{error}</p>
        <div class="btn-row">{retry}</div>
      </div>
    );
  }
  if (!entry) {
    const content = (
      <Empty title="That server is not listed" action={<a class="btn" href="/app/updates/security">All servers</a>}>
        It may have been removed from management.
      </Empty>
    );
    return embedded ? <div class="span">{content}</div> : <div class="board">{content}</div>;
  }
  const st = stateOf(entry);
  const toFix = entry.findings
    .filter((f) => !f.ignored && (f.tone === "bad" || f.tone === "warn"))
    .sort((a, b) => (a.tone === "bad" ? 0 : 1) - (b.tone === "bad" ? 0 : 1));
  const good = entry.findings.filter((f) => !f.ignored && f.tone === "ok");
  const unknown = entry.findings.filter((f) => !f.ignored && f.tone === "unknown");
  const ignored = entry.findings.filter((f) => f.ignored);
  const rowProps = {
    hostId: entry.host_id,
    hostName: entry.name,
    reload: refreshAll,
  };
  const matchedDevice = devices.find((d) => d.host_id === entry.host_id);

  const body = (
    <>
      {error && <p class="error" role="alert">{error}</p>}
      {entry.error && <p class="warn-line" role="status">{entry.error}</p>}
      {actionError && <p class="error" role="alert">{actionError}</p>}
      <div class="grid12">
        <section class="pn w12" aria-label="Checks">
          <div class="pn-h">
            <h2>To fix</h2>
            <span class="s">{toFix.length ? `${toFix.length} to fix` : ""}</span>
            {!!data.ai_ready && !isSelf && toFix.some((f) => !!f.fix) && (
              <button
                type="button"
                class="bt go"
                onClick={() => openAiServer({
                  hostId: entry.host_id,
                  hostName: entry.name,
                  reload: refreshAll,
                })}
              >
                Fix with AI
              </button>
            )}
          </div>
          {toFix.length ? (
            <ul class="rows sec-checks">
              {toFix.map((f) => (
                <FindingRow
                  key={f.id}
                  finding={f}
                  {...rowProps}
                  action={f.fix ? (
                    <button
                      type="button"
                      class="bt"
                      onClick={() => openFinding({ finding: f, hostId: entry.host_id, hostName: entry.name, reload: refreshAll })}
                    >
                      {f.fix === "host_tools_remove" || f.fix.startsWith("host_tools_remove:")
                        ? "Remove"
                        : "Fix"}
                    </button>
                  ) : undefined}
                />
              ))}
            </ul>
          ) : (
            <p class="pad s">Nothing to fix.</p>
          )}
          <details class="mt sec-details">
            <summary>Good ({good.length})</summary>
            {good.length ? (
              <ul class="rows sec-checks">{good.map((f) => <FindingRow key={f.id} finding={f} {...rowProps} />)}</ul>
            ) : (
              <p class="s sec-empty">None.</p>
            )}
          </details>
          <details class="mt sec-details">
            <summary>Could not check ({unknown.length})</summary>
            {unknown.length ? (
              <ul class="rows sec-checks">{unknown.map((f) => <FindingRow key={f.id} finding={f} {...rowProps} />)}</ul>
            ) : (
              <p class="s sec-empty">Nothing was missed.</p>
            )}
          </details>
          <details class="mt sec-details">
            <summary>Ignored ({ignored.length})</summary>
            {ignored.length ? (
              <ul class="rows sec-checks">
                {ignored.map((f) => (
                  <FindingRow
                    key={f.id}
                    finding={f}
                    {...rowProps}
                    action={
                      <button
                        type="button"
                        class="bt"
                        disabled={busyFinding === f.id}
                        onClick={() => void countAgain(f.id)}
                      >
                        {busyFinding === f.id ? "Saving…" : "Count it again"}
                      </button>
                    }
                  />
                ))}
              </ul>
            ) : (
              <p class="s sec-empty">No findings are ignored.</p>
            )}
          </details>
        </section>
        {!isSelf && (
          <section class="pn w12" aria-label="Ways into this server">
            <div class="pn-h">
              <h2>Ways into this server</h2>
            </div>
            <div class="pb">
              <AccessPanel hostId={entry.host_id} onChanged={() => void reload()} />
            </div>
          </section>
        )}
        {!isSelf && entry.crowdsec && (
          <section class="pn w12" aria-label="CrowdSec">
            <div class="pn-h">
              <h2>CrowdSec</h2>
              {entry.crowdsec.version && <span class="s">{entry.crowdsec.version}</span>}
            </div>
            <div class="pb">
              <Blocked
                key={entry.host_id}
                machines={[{ host_id: entry.host_id, name: entry.name }]}
                single
                token={csToken}
                onChanged={() => void reload()}
              />
            </div>
          </section>
        )}
      </div>
      <Outstanding servers={[{ id: matchedDevice?.id ?? entry.host_id, host_id: entry.host_id, name: entry.name }]} />
    </>
  );

  if (embedded) return <div class="span">{body}</div>;

  return (
    <div class="board">
      <PageHead
        title={isSelf ? "OpsDesk itself" : entry.name}
        status={st.label}
        tone={st.tone === "bad" ? "bad" : st.tone === "warn" ? "warn" : undefined}
        back={{ label: "Security", href: "/app/updates/security" }}
        actions={!isSelf ? <a class="bt" href="/app/updates/security">All servers</a> : undefined}
      />
      {body}
    </div>
  );
}
