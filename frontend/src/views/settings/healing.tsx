// Self-healing: the rules that try a fix before anyone is told, and the ones that would fit.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { Bar } from "../../progress";
import { Empty, Skeleton } from "../../ui";
import { RuleRow } from "../healing/card";
import { sentence, type Suggestion, useRules } from "../healing/data";
import { errMessage, op } from "./common";
import "../healing/healing.css";

export function HealingView() {
  const { rules, error, jobs, load } = useRules();
  const [offers, setOffers] = useState<Suggestion[] | null>(null);
  const [failed, setFailed] = useState("");
  const [saving, setSaving] = useState("");
  const count = rules?.length;
  useEffect(() => {
    if (count == null) return;
    read<{ suggestions: Suggestion[] }>("healing.suggest").then((r) => setOffers(r.suggestions), (e) => setFailed(errMessage(e)));
  }, [count]);
  const add = (list: Suggestion[], key: string) => {
    setSaving(key);
    setFailed("");
    Promise.all(list.map(({ kind, target, host_id, fix, name }) => op("healing.save", { kind, target, host_id, fix, name })))
      .catch((e) => setFailed(errMessage(e)))
      .finally(() => (setSaving(""), void load()));
  };
  const keyOf = (s: Suggestion) => `${s.kind}:${s.host_id}:${s.target}`;
  return (
    <div class="healing-page">
      {(error || failed) && <p class="error" role="alert">{error || failed}</p>}
      {!rules && !error && <Skeleton />}
      {rules && (
        <div class="grid12">
          <section class="pn w7" aria-label="Your rules">
            <div class="pn-h"><h2>Your rules</h2><a href="/app/activity?q=self-healing">What they did</a></div>
            {rules.length ? <ul class="heal">{rules.map((r) => <RuleRow key={r.id} rule={r} job={jobs[r.id]} load={() => void load()} fail={setFailed} />)}</ul>
              : <Empty title="No rules yet">Turn on one of the suggestions, or make your own.</Empty>}
          </section>
          <section class="pn w5" aria-label="Suggestions">
            <div class="pn-h"><h2>Suggestions</h2>{offers && offers.length > 1 && <button type="button" class="bt" disabled={!!saving} onClick={() => add(offers, "all")}>Turn all on</button>}</div>
            {!offers && !failed && <div class="pb"><p class="s">Looking at what runs on your servers</p><Bar share={null} label="Looking at your servers" /></div>}
            {offers && !offers.length && <p class="pad s">Nothing more to suggest. New checks and servers show up here.</p>}
            <ul class="heal">
              {offers?.map((s) => (
                <li class="heal-row" key={keyOf(s)}>
                  <div><strong>{s.subject}</strong><p>{sentence(s)}</p></div>
                  <button type="button" class="bt" disabled={!!saving} aria-label={`Turn on for ${s.subject}`} onClick={() => add([s], keyOf(s))}>Turn on</button>
                </li>
              ))}
            </ul>
          </section>
        </div>
      )}
    </div>
  );
}
