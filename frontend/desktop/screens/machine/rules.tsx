// This machine's own alert limits, and pausing its alerts.
import { useState } from "preact/hooks";
import { loadAlerts, useAlerts } from "../../../src/store";
import type { AlertHost, RulesForm } from "../../../src/types";
import { openPage } from "../../nav";
import { Btn, op, Said, useAct } from "./parts";

const FIELDS: [string, string][] = [
  ["cpu", "CPU above (%)"], ["cpu_for", "for (minutes)"],
  ["mem", "Memory above (%)"], ["mem_for", "for (minutes)"],
  ["load_mult", "Load above (× processor count)"], ["load_for", "for (minutes)"],
  ["disk_warn", "Disk warning at (% used)"], ["disk_critical", "Disk critical at (% used)"],
  ["unreachable_for", "Unreachable for (minutes)"],
];

function Editor({ h }: { h: AlertHost }) {
  const [rules, setRules] = useState<RulesForm>(h.rules);
  const [minutes, setMinutes] = useState("60");
  const [reason, setReason] = useState("");
  const act = useAct(loadAlerts);
  const set = (k: string, v: string) => setRules({ ...rules, [k]: v });
  const paused = h.paused_until > 0;
  return (
    <>
      <Said act={act} />
      <form class="mt-form" onSubmit={(e) => (e.preventDefault(), void act.run(() => op("machines.snooze", { host_id: h.id, minutes, reason }), "Alerts paused."))}>
        <strong>Pause alerts</strong>
        {paused && <p>Paused until {new Date(h.paused_until * 1000).toLocaleString()}{h.pause_reason ? `: ${h.pause_reason}` : ""}</p>}
        <div class="mt-buttons">
          <select aria-label="Pause for" value={minutes} onChange={(e) => setMinutes(e.currentTarget.value)}>
            <option value="60">1 hour</option><option value="240">4 hours</option><option value="1440">1 day</option><option value="10080">1 week</option>
          </select>
          <input aria-label="Reason (optional)" placeholder="Reason (optional)" value={reason} onInput={(e) => setReason(e.currentTarget.value)} />
          <Btn submit disabled={act.busy}>Pause</Btn>
          {paused && <Btn disabled={act.busy} onClick={() => void act.run(() => op("machines.snooze", { host_id: h.id, clear: true }), "Alerts resumed.")}>Resume now</Btn>}
        </div>
      </form>
      <form class="mt-form" onSubmit={(e) => (e.preventDefault(), void act.run(() => op("machines.save_host_rules", { host_id: h.id, rules })))}>
        <p class="dk-muted">
          {h.overrides.length ? `This machine differs from the defaults: ${h.overrides.join(", ")}.` : "This machine uses the defaults."}{" "}
          <button type="button" class="dk-link" onClick={() => openPage("/settings/alerts")}>Change the defaults</button>
        </p>
        {FIELDS.map(([k, label]) => (
          <label class="mt-field" key={k}>
            <span>{label}</span>
            <input inputMode="decimal" value={rules[k] ?? ""} onInput={(e) => set(k, e.currentTarget.value)} />
          </label>
        ))}
        <label class="mt-field">
          <span>Services that must run (one per line)</span>
          <textarea rows={3} value={rules.services ?? ""} onInput={(e) => set("services", e.currentTarget.value)} />
        </label>
        <label class="mt-field">
          <span>Notifications</span>
          <select value={rules.notify_mode ?? "default"} onChange={(e) => set("notify_mode", e.currentTarget.value)}>
            <option value="default">Use the default destinations</option>
            <option value="silent">Silent (show here only)</option>
            <option value="topic">Own ntfy topic</option>
          </select>
        </label>
        {rules.notify_mode === "topic" && (
          <label class="mt-field"><span>ntfy topic</span><input value={rules.notify_topic ?? ""} onInput={(e) => set("notify_topic", e.currentTarget.value)} /></label>
        )}
        <Btn submit kind="primary" disabled={act.busy}>Save rules</Btn>
      </form>
    </>
  );
}

export function AlertRules({ hostId }: { hostId: string }) {
  const { alerts, error } = useAlerts();
  const h = alerts?.hosts.find((x) => x.id === hostId);
  if (error && !h) return <p class="dk-err" role="alert">{error}</p>;
  if (!alerts) return <p class="dk-muted" role="status">Loading…</p>;
  if (!h) return <p class="dk-muted">This machine has no alert rules.</p>;
  return <Editor key={JSON.stringify(h.rules) + h.paused_until} h={h} />;
}
