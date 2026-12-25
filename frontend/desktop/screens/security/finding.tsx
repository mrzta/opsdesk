// One finding: why it matters, how to fix it, preview the fix, apply or undo it, or ignore it.
import { useState } from "preact/hooks";
import { call } from "../../../src/api";
import { ask } from "../../../src/modal";
import { errText } from "../../pieces";
import {
  isSelfId,
  type Finding,
  type FixCheckResult,
  type FixResult,
} from "../../../src/views/security/data";
import { Explain } from "./explain";

type Reload = () => Promise<void> | void;

function FindingDialog({
  finding,
  hostId,
  hostName,
  reload,
  close,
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
    setBusy("check");
    setError("");
    setCheck(null);
    setResult(null);
    setUndone(false);
    try {
      setCheck(await call<FixCheckResult>("security.fix_check", { host_id: hostId, what: finding.fix }));
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy("");
    }
  }

  async function runFix() {
    if (!finding.fix || !check?.allowed) return;
    setBusy("fix");
    setError("");
    try {
      setResult(await call<FixResult>("security.fix", { host_id: hostId, what: finding.fix, ack }));
    } catch (e) {
      setError(errText(e));
    }
    try {
      await reload();
    } catch {
      /* the page shows its own error; the reply still stands */
    }
    setBusy("");
  }

  async function undoFix() {
    const what = finding.undo || finding.fix;
    if (!what) return;
    setBusy("undo");
    setError("");
    try {
      const r = await call<FixResult>("security.fix_undo", { host_id: hostId, what });
      setResult(r);
      if (r.ok) setUndone(true);
    } catch (e) {
      setError(errText(e));
    }
    try {
      await reload();
    } catch {
      /* the page shows its own error */
    }
    setBusy("");
  }

  async function toggleIgnore() {
    setBusy("ignore");
    setError("");
    try {
      await call(finding.ignored ? "security.unignore" : "security.ignore", {
        host_id: hostId,
        finding: finding.id,
      });
      await reload();
      close();
    } catch (e) {
      setError(errText(e));
      setBusy("");
    }
  }

  const okDone = !!result && result.ok && result.kept && !undone;
  const showPlan = !!check?.allowed && !result && !undone;
  const hostTools = (finding.fix || finding.undo || "").startsWith("host_tools_remove");
  const canUndo = okDone ? finding.fix !== "security_updates" : !!finding.undo && !check && !result;
  const passwordOnly = check?.password_only ?? [];

  return (
    <div class="se-finding">
      <p class="se-note">On {hostName}</p>
      <p class="se-finding-detail">{finding.detail}</p>
      <h3>Why it matters</h3>
      <p>{finding.why}</p>
      <h3>How to fix it</h3>
      <p>{finding.how}</p>
      {finding.tone !== "ok" && !isSelfId(hostId) && (
        <Explain kind="sec_check" subject={`${hostId}/${finding.id}`} label="Explain this" area="security" />
      )}
      {finding.fix === "ssh_keys_only" && !okDone && (
        <p class="se-note">
          Turning off password sign-in means an SSH key will be the only way in. OpsDesk tests a new connection right
          after the change and puts the old settings back if that fails.
        </p>
      )}
      {hostTools && !okDone && (
        <p class="se-warnline">
          Removing these tools loses their panel actions and guest-management features. The hosting provider can still
          reach disk and memory from outside. Nothing inside the server can prevent that.
        </p>
      )}
      {error && <p class="se-errline" role="alert">{error}</p>}
      {check && !check.allowed && (
        <p class="se-warnline" role="status">{check.reason || "OpsDesk cannot do this fix safely here."}</p>
      )}
      {showPlan && (
        <div class="se-plan">
          {check!.changes.length ? (
            <>
              <p class="se-note">OpsDesk will:</p>
              <ul class="se-plainlist">
                {check!.changes.map((c, i) => (
                  <li key={i}>{c}</li>
                ))}
              </ul>
            </>
          ) : (
            <p class="se-note">Nothing needs changing.</p>
          )}
          {passwordOnly.length > 0 && (
            <div class="se-notice">
              <strong>These accounts still sign in with a password only: {passwordOnly.join(", ")}.</strong>
              <p>Turning off password sign-in stops them signing in with a password. They need an SSH key first.</p>
              <label class="se-check">
                <input type="checkbox" checked={ack} onChange={(e) => setAck(e.currentTarget.checked)} />
                <span>I understand these accounts need an SSH key</span>
              </label>
            </div>
          )}
        </div>
      )}
      {result && (okDone || (result.ok && undone) ? (
        <p class="se-okline" role="status">
          {result.message || (undone ? "The change was undone." : "The fix is kept.")}
        </p>
      ) : (
        <p class="se-warnline" role="status">{result.message || "The change was not kept."}</p>
      ))}
      {busy === "fix" && (
        <p class="se-working" role="status">
          Working… This can take a few minutes; you can leave this page.
        </p>
      )}
      {busy === "undo" && <p class="se-working" role="status">Undoing the change…</p>}
      <div class="dk-actions se-factacts">
        {finding.fix && !check && !result && (
          <button type="button" class="dk-btn primary" disabled={busy === "check"} onClick={() => void startFix()}>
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
            class="dk-btn primary"
            disabled={busy === "fix" || !check!.changes.length || (passwordOnly.length > 0 && !ack)}
            onClick={() => void runFix()}
          >
            {busy === "fix" ? "Working…" : hostTools ? "Remove" : "Do it"}
          </button>
        )}
        {canUndo && (
          <button type="button" class="dk-btn" disabled={!!busy} onClick={() => void undoFix()}>
            {busy === "undo" ? "Undoing…" : hostTools ? "Install again" : okDone ? "Undo" : "Turn it off"}
          </button>
        )}
        <button type="button" class="dk-btn" disabled={busy === "ignore"} onClick={() => void toggleIgnore()}>
          {busy === "ignore" ? "Saving…" : finding.ignored ? "Count it again" : "Ignore"}
        </button>
        {!finding.ignored && <span class="se-note">You can bring it back.</span>}
        <button
          type="button"
          class="dk-btn"
          disabled={busy === "fix" || busy === "undo"}
          onClick={() => close()}
        >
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
  void ask<void>(
    ctx.finding.title,
    (close) => (
      <FindingDialog
        finding={ctx.finding}
        hostId={ctx.hostId}
        hostName={ctx.hostName}
        reload={ctx.reload}
        close={close}
      />
    ),
    true,
  );
}
