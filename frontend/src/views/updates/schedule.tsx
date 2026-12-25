// Schedule: the next 14 days, day by day, and the pauses (days when nothing installs or restarts by itself).
import { useState } from "preact/hooks";
import { Confirm, Status, op } from "../network/common";
import { type Rollout, dayWord, notPausedText, useRun } from "./common";

function PausePanel({ d, reload }: { d: Rollout; reload: () => Promise<void> | void }) {
  const act = useRun(reload);
  const [adding, setAdding] = useState(false);
  const [f, setF] = useState({ start: d.today, end: d.today, reason: "" });
  return (
    <section class="pn" aria-label="Pause updates">
      <div class="pn-h">
        <h2 class="ph-section">Pause updates</h2>
        <span class="s">{d.active_freeze ? `Paused now, until ${d.active_freeze.end}` : ""}</span>
      </div>
      <div class="pb">
        <p class="s">While paused, nothing is installed or restarted by itself. You can still update by hand by giving a reason.</p>
        {!!d.not_paused?.length && <p class="warn-text" role="alert">{notPausedText(d.not_paused)}</p>}
        {d.freezes.length > 0 && (
          <ul class="rows">
            {d.freezes.map((x) => (
              <li key={x.id}>
                <span class="two"><strong>{x.start} to {x.end}</strong><small>{x.reason}{d.active_freeze?.id === x.id ? " · paused now" : ""}</small></span>
                <Confirm label="Remove" title={`Remove the pause ${x.start} to ${x.end}?`} confirmLabel="Remove the pause" busy={act.busy} secondary onConfirm={async () => void (await act.run(() => op("patching.freeze_delete", { freeze_id: x.id }), "Pause removed."))}>
                  Servers get their own automatic updates back.
                </Confirm>
              </li>
            ))}
          </ul>
        )}
        {!adding ? (
          <div class="acts"><button type="button" class="bt" onClick={() => setAdding(true)}>Pause updates…</button></div>
        ) : (
          <form
            class="flow"
            aria-label="Pause updates"
            onSubmit={async (e) => {
              e.preventDefault();
              const saved = (r: { not_paused: string[] }) => (r.not_paused.length ? `Pause saved. ${notPausedText(r.not_paused)}` : "Pause saved.");
              if (await act.run(() => op<{ not_paused: string[] }>("patching.freeze_add", f), saved)) (setF({ ...f, reason: "" }), setAdding(false));
            }}
          >
            <label class="field"><span>From</span><input id="fz-start" type="date" required value={f.start} onInput={(e) => setF({ ...f, start: e.currentTarget.value })} /></label>
            <label class="field"><span>To, inclusive</span><input id="fz-end" type="date" required value={f.end} onInput={(e) => setF({ ...f, end: e.currentTarget.value })} /></label>
            <label class="field"><span>Why</span><input id="fz-reason" required maxLength={200} value={f.reason} onInput={(e) => setF({ ...f, reason: e.currentTarget.value })} /></label>
            <div class="acts">
              <button class="bt go" type="submit" disabled={act.busy}>Pause</button>
              <button class="bt" type="button" onClick={() => setAdding(false)}>Cancel</button>
            </div>
          </form>
        )}
        <Status error={act.error} note={act.note} />
      </div>
    </section>
  );
}

export function ScheduleTab({ d, reload }: { d: Rollout; reload: () => Promise<void> | void }) {
  const planned = d.days.some((x) => x.freeze || x.entries.length);
  const what = (x: Rollout["days"][number]) => JSON.stringify([!!x.freeze, x.entries.map((i) => [i.time, i.text])]);
  const same = planned && d.days.every((x) => what(x) === what(d.days[0])); // fourteen equal boxes say nothing
  return (
    <>
      <section class="pn" aria-label="Next 14 days">
        <div class="pn-h"><h2 class="ph-section">Next 14 days</h2></div>
        <div class="pb">
          {!planned && <p class="s">Nothing is planned: no server has automatic updates in this time.</p>}
          {same && <p class="s">The same every day:</p>}
          {same && <ul class="up-list">{d.days[0].freeze ? <li>Paused</li> : d.days[0].entries.map((i, n) => <li key={n}>{i.time} {i.text}</li>)}</ul>}
          {planned && !same && <ol class="up-days">
            {d.days.map((x) => (
              <li key={x.date} class={x.freeze ? "up-paused" : ""}>
                <b>{dayWord(x.date, d.today)}</b>
                {x.freeze && !x.entries.length && <span class="up-t">Paused</span>}
                {x.entries.map((i, n) => <span key={n} class="up-e">{i.time} {i.text}</span>)}
              </li>
            ))}
          </ol>}
        </div>
      </section>
      <PausePanel d={d} reload={reload} />
    </>
  );
}
