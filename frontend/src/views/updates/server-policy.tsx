// Updates policy form conversion helpers.
import type { DeviceUpdates } from "../../device-store";

export function policyToForm(u: DeviceUpdates): Record<string, string> {
  const p = u.policy;
  const auto = p.auto_reboot || "never";
  const isWd = auto.startsWith("weekday:");
  const perStack = Object.entries(p.stacks?.per_stack ?? {})
    .map(([k, v]) => `${k}=${v}`)
    .join(", ");
  return {
    name: p.name || "default",
    os_updates: p.os_updates || "all",
    window_start: p.window?.start || "03:00",
    window_end: p.window?.end || "05:00",
    auto_reboot: isWd ? "weekday" : auto,
    reboot_weekday: isWd ? auto.slice("weekday:".length) : "sun",
    excluded_packages: (p.excluded_packages ?? []).join(", "),
    stacks_mode: p.stacks?.mode || "auto",
    stacks_rollback: p.stacks?.rollback === false ? "no" : "yes",
    stacks_interval: String(p.stacks?.interval_hours ?? 4),
    stacks_root: p.stacks?.root || "/srv/stacks",
    stacks_protected: (p.stacks?.protected ?? []).join(", "),
    stacks_per_stack: perStack,
    notify_mode: p.notify?.mode || "alerts",
    notify_topic: p.notify?.topic || "",
    notify_summary: p.notify?.summary ? "on" : "",
    security_stale_days: String(p.notify?.security_stale_days ?? 3),
    reboot_stale_days: String(p.notify?.reboot_stale_days ?? 7),
    reboot_debt_days: String(p.notify?.reboot_debt_days ?? 14),
  };
}

