// "Alert rules" on the device page: this device's own thresholds and the pause switch.
// Reads the alerts record; the server says which rules differ from the defaults.
import { useEffect, useState } from "preact/hooks";
import { ago } from "../../format";
import { loadAlerts, useAlerts, useTick } from "../../store";
import type { AlertHost } from "../../types";
import { Status, errMessage, op } from "../network/common";
import { RulesFields } from "./rules-form";
import { Skeleton } from "../../ui";

function Editor({ h }: { h: AlertHost }) {
  const [rules, setRules] = useState(h.rules);
  const rulesKey = JSON.stringify(h.rules);
  useEffect(() => setRules(h.rules), [rulesKey]);
  const [minutes, setMinutes] = useState("60");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  async function run(fn: () => Promise<unknown>, done: string) {
    setBusy(true);
    setError("");
    setNote("");
    try {
      await fn();
      await loadAlerts();
      setNote(done);
    } catch (e) {
      setError(errMessage(e));
    } finally {
      setBusy(false);
    }
  }
  const paused = h.paused_until > 0;
  return (
    <div class="stack">
      <p class="muted">
        {h.overrides.length ? `This device differs from the defaults: ${h.overrides.join(", ")}.` : "This device uses the defaults."} <a href="/app/settings/alerts">Change the defaults</a>
      </p>
      <form class="net-form" onSubmit={(e) => (e.preventDefault(), void run(() => op("machines.save_host_rules", { host_id: h.id, rules }), "Saved."))}>
        <RulesFields id="dr" value={rules} onChange={setRules} />
        <div class="btn-row"><button class="btn" type="submit" disabled={busy}>Save rules</button></div>
      </form>
      <form
        class="net-form"
        onSubmit={(e) => {
          e.preventDefault();
          void run(() => op("machines.snooze", { host_id: h.id, minutes, reason }), "Alerts paused.");
        }}
      >
        <h3>Pause alerts</h3>
        {paused && <p class="sub">Paused until {new Date(h.paused_until * 1000).toLocaleString()} ({ago(h.paused_until)}){h.pause_reason ? `: ${h.pause_reason}` : ""}</p>}
        <div class="field">
          <label for="dr-snooze-min">Pause for</label>
          <select id="dr-snooze-min" value={minutes} onChange={(e) => setMinutes(e.currentTarget.value)}>
            <option value="60">1 hour</option>
            <option value="240">4 hours</option>
            <option value="1440">1 day</option>
            <option value="10080">1 week</option>
          </select>
        </div>
        <div class="field">
          <label for="dr-snooze-why">Reason (optional)</label>
          <input id="dr-snooze-why" value={reason} onInput={(e) => setReason(e.currentTarget.value)} />
        </div>
        <div class="btn-row">
          <button class="btn secondary" type="submit" disabled={busy}>Pause</button>
          {paused && <button class="btn secondary" type="button" disabled={busy} onClick={() => void run(() => op("machines.snooze", { host_id: h.id, clear: true }), "Alerts resumed.")}>Resume now</button>}
        </div>
      </form>
      <Status error={error} note={note} />
    </div>
  );
}

export function DeviceAlertRules({ hostId }: { hostId: string }) {
  const { alerts: a } = useAlerts();
  useTick(60);
  const h = a?.hosts.find((x) => x.id === hostId);
  return (
    <section aria-labelledby="dev-rules">
      <details>
        <summary id="dev-rules"><strong>Alert rules and pause</strong>{h && h.paused_until > 0 ? " (paused)" : h && h.overrides.length ? " (custom)" : ""}</summary>
        {!h ? <Skeleton /> : <Editor key={h.id} h={h} />}
      </details>
    </section>
  );
}
