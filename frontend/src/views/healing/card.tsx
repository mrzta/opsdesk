// One rule as a row, and the panel on the page of a check that says what happens when it stops.
import { ago } from "../../format";
import { ask } from "../../modal";
import { Bar } from "../../progress";
import type { BgJob as Job } from "../../types";
import { errMessage, op } from "../network/common";
import { type Rule, sentence, useRules } from "./data";
import { askRule } from "./form";

export function RuleRow({ rule: r, job, load, fail, plain }: { rule: Rule; job?: Job; load: () => void; fail: (text: string) => void; plain?: boolean }) {
  const run = (id: string, input: Record<string, unknown>) => op(id, input).then(load, (e) => fail(errMessage(e)));
  const busy = job?.state === "running" || r.last?.running;
  const test = async () => {
    const yes = await ask<boolean>("Try the fix now", (close) => (
      <>
        <p>{r.fix === "clean" ? `OpsDesk clears the old Docker images on ${r.server} now.` : `OpsDesk restarts ${r.name} on ${r.server} now, and checks that it comes back. It is away for a moment.`}</p>
        <div class="btn-row"><button type="button" class="btn" onClick={() => close(true)}>{r.fix === "clean" ? "Clear now" : "Restart now"}</button><button type="button" class="btn secondary" onClick={() => close()}>Cancel</button></div>
      </>
    ));
    if (yes) void run("healing.try", { rule_id: r.id });
  };
  return (
    <li class="heal-row">
      <div>
        {!plain && <strong>{r.subject}</strong>}
        <p>{sentence(r)}</p>
        {busy ? (
          <><small>{job?.detail || "Trying the fix"}</small><Bar share={null} label="Trying the fix" /></>
        ) : r.stopped ? (
          <small>You stopped {r.name}, so this waits until you start it again.</small>
        ) : r.last ? (
          <small class={r.last.ok ? "" : "bad-text"}>{ago(r.last.at)}: {r.last.text}</small>
        ) : (
          <small>Not needed so far.</small>
        )}
        <div class="btn-row">
          <button type="button" class="bt" disabled={busy} onClick={() => void test()}>Try it now</button>
          <button type="button" class="bt" onClick={async () => (await askRule(r, "Change this rule")) && load()}>Change</button>
          <button type="button" class="bt" onClick={() => void run("healing.remove", { rule_id: r.id })}>Remove</button>
        </div>
      </div>
      <input class="switch" type="checkbox" role="switch" aria-label={`Rule for ${r.subject}`} checked={r.enabled} onChange={(e) => void run("healing.switch", { rule_id: r.id, on: e.currentTarget.checked })} />
    </li>
  );
}

/** On the page of a check or an app: its rule, or the button that makes one. */
export function IfItStops({ checkId, name, host }: { checkId: string; name: string; host?: { id: string } }) {
  const { rules, error, jobs, load } = useRules();
  const mine = (rules ?? []).filter((r) => r.kind === "service" && r.target === checkId);
  const fail = (text: string) => void ask("That did not work", () => <p>{text}</p>);
  if (error || !rules) return null;
  return (
    <section class="pn span" aria-label="If it stops answering">
      <div class="pn-h"><h2>If it stops answering</h2><a href="/app/settings/healing">All rules</a></div>
      {mine.length ? (
        <ul class="heal">{mine.map((r) => <RuleRow key={r.id} rule={r} job={jobs[r.id]} load={() => void load()} fail={fail} plain />)}</ul>
      ) : (
        <div class="pb note-row">
          <p>You get an alert. OpsDesk can restart it first, and alert you only if that does not help.</p>
          <button type="button" class="btn secondary" onClick={async () => (await askRule({ kind: "service", target: checkId, host_id: host?.id ?? "" }, `When ${name} stops`)) && void load()}>Set up a restart</button>
        </div>
      )}
    </section>
  );
}
