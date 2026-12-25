// The machine alert rules as one form: used for the fleet defaults (Settings → Alerts) and for one
// device (device page). Values are the form strings the server sends and takes.
import type { RulesForm } from "../../types";

const NUM: [string, string, string][] = [
  ["cpu", "CPU above (%)", "cpu_for"],
  ["mem", "Memory above (%)", "mem_for"],
  ["load_mult", "Load above (× CPU count)", "load_for"],
];

export function RulesFields({ id, value, onChange }: { id: string; value: RulesForm; onChange: (v: RulesForm) => void }) {
  const set = (k: string, v: string) => onChange({ ...value, [k]: v });
  const num = (k: string, label: string) => (
    <div class="field">
      <label for={`${id}-${k}`}>{label}</label>
      <input id={`${id}-${k}`} inputMode="decimal" value={value[k] ?? ""} onInput={(e) => set(k, e.currentTarget.value)} />
    </div>
  );
  return (
    <div class="net-form">
      {NUM.map(([k, label, f]) => (
        <div class="row-pair" key={k}>
          {num(k, label)}
          {num(f, "for (minutes)")}
        </div>
      ))}
      <div class="row-pair">
        {num("disk_warn", "Disk warning at (% used)")}
        {num("disk_critical", "Disk critical at (% used)")}
      </div>
      {num("unreachable_for", "Unreachable for (minutes)")}
      <div class="field">
        <label for={`${id}-services`}>Services that must run (one per line)</label>
        <textarea id={`${id}-services`} rows={3} value={value.services ?? ""} onInput={(e) => set("services", e.currentTarget.value)} />
      </div>
      <div class="field">
        <label for={`${id}-notify_mode`}>Notifications</label>
        <select id={`${id}-notify_mode`} value={value.notify_mode ?? "default"} onChange={(e) => set("notify_mode", e.currentTarget.value)}>
          <option value="default">Use the default destinations</option>
          <option value="silent">Silent (show here only)</option>
          <option value="topic">Own ntfy topic</option>
        </select>
      </div>
      {value.notify_mode === "topic" && (
        <div class="field">
          <label for={`${id}-notify_topic`}>ntfy topic</label>
          <input id={`${id}-notify_topic`} value={value.notify_topic ?? ""} onInput={(e) => set("notify_topic", e.currentTarget.value)} />
        </div>
      )}
    </div>
  );
}
