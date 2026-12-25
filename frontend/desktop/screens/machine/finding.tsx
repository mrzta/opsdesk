// One finding: what it means, and fixing or undoing it after seeing what would change.
import { useState } from "preact/hooks";
import type { Finding, FixCheckResult, FixResult } from "../../../src/views/security/data";
import { errText } from "../../pieces";
import { Btn, confirmAsk, op, type Action } from "./parts";

export function FindingDetail({ finding, hostId, reload, ignore }: { finding: Finding; hostId: string; reload: () => Promise<void>; ignore: Action }) {
  const [busy, setBusy] = useState<"" | "check" | "fix" | "undo">("");
  const [check, setCheck] = useState<FixCheckResult | null>(null);
  const [result, setResult] = useState<FixResult | null>(null);
  const [undone, setUndone] = useState(false);
  const [ack, setAck] = useState(false);
  const [error, setError] = useState("");

  async function step(kind: "check" | "fix" | "undo", fn: () => Promise<void>) {
    setBusy(kind);
    setError("");
    try {
      await fn();
    } catch (e) {
      setError(errText(e));
    }
    if (kind !== "check") await reload();
    setBusy("");
  }
  const startFix = () =>
    step("check", async () => {
      setResult(null);
      setUndone(false);
      setCheck(await op<FixCheckResult>("security.fix_check", { host_id: hostId, what: finding.fix }));
    });
  const runFix = () => step("fix", async () => setResult(await op<FixResult>("security.fix", { host_id: hostId, what: finding.fix, ack })));

  const hostTools = (finding.fix || finding.undo || "").startsWith("host_tools_remove");
  const okDone = !!result && result.ok && result.kept && !undone;
  const showPlan = !!check?.allowed && !result && !undone;
  const canUndo = okDone ? finding.fix !== "security_updates" : !!finding.undo && !check && !result;
  const passwordOnly = check?.password_only ?? [];

  async function undo() {
    if (!(await confirmAsk(hostTools ? "Install it again?" : "Undo this fix?", `${finding.title}. The server goes back to how it was before the fix.`, hostTools ? "Install again" : "Undo", true))) return;
    await step("undo", async () => {
      const r = await op<FixResult>("security.fix_undo", { host_id: hostId, what: finding.undo || finding.fix });
      setResult(r);
      if (r.ok) setUndone(true);
    });
  }

  return (
    <>
      <p>{finding.detail}</p>
      <strong>Why it matters</strong>
      <p>{finding.why}</p>
      <strong>How to fix it</strong>
      <p>{finding.how}</p>
      {finding.fix === "ssh_keys_only" && !okDone && <p class="mt-warn">After this an SSH key is the only way in. OpsDesk tests a new connection right after the change and puts the old settings back if that fails.</p>}
      {hostTools && !okDone && <p class="mt-warn">Removing these tools loses their panel actions and guest management. The hosting provider can still reach disk and memory from outside.</p>}
      {error && <p class="dk-err" role="alert">{error}</p>}
      {check && !check.allowed && <p class="mt-warn" role="status">{check.reason || "OpsDesk cannot do this fix safely here."}</p>}
      {showPlan && (check.changes.length ? <><p>OpsDesk will:</p><pre class="mt-pre">{check.changes.join("\n")}</pre></> : <p>Nothing needs changing.</p>)}
      {showPlan && passwordOnly.length > 0 && (
        <>
          <p class="mt-warn">These accounts sign in with a password only: {passwordOnly.join(", ")}. They need an SSH key first.</p>
          <label class="mt-check"><input type="checkbox" checked={ack} onChange={(e) => setAck(e.currentTarget.checked)} />I understand these accounts need an SSH key</label>
        </>
      )}
      {result && <p class={okDone || (result.ok && undone) ? "dk-ok" : "mt-warn"} role="status">{result.message || (undone ? "The change was undone." : okDone ? "The fix is kept." : "The change was not kept.")}</p>}
      {(busy === "fix" || busy === "undo") && <p class="dk-muted" role="status">Working… This can take a few minutes.</p>}
      <div class="mt-buttons">
        {finding.fix && !check && !result && <Btn kind="primary" disabled={!!busy} onClick={() => void startFix()}>{busy === "check" ? "Checking…" : hostTools ? "Remove" : finding.undo ? "Let them in" : "Fix it"}</Btn>}
        {finding.fix && showPlan && <Btn kind="primary" disabled={!!busy || !check.changes.length || (passwordOnly.length > 0 && !ack)} onClick={() => void runFix()}>{hostTools ? "Remove" : "Do it"}</Btn>}
        {canUndo && <Btn disabled={!!busy} onClick={() => void undo()}>{hostTools ? "Install again" : okDone ? "Undo" : "Turn it off"}</Btn>}
        <Btn disabled={!!busy || ignore.disabled} onClick={ignore.run}>{ignore.label}</Btn>
      </div>
    </>
  );
}
