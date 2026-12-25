// What the Updates pages share: the shapes of what patching.* returns, how a server's need is counted,
// and one way to run an action with its result kept next to the button.
import { useState } from "preact/hooks";
import { loadDeviceJobs } from "../../device-store";
import { load } from "../../store";
import { isWindowsPc, type Device } from "../../types";
import { errMessage } from "../network/common";
import { refreshAfter } from "../../crash";

export type PlanHost = { name: string; update: boolean; reboot: boolean; why?: string[]; loses_mounts?: string[]; stops_guests?: string[] };
export const RESTARTS_OPSDESK = "OpsDesk restarts during this update and is back in about a minute. The VPN keeps running.";

export type Plan = { waves: { name: string; hosts: PlanHost[] }[]; soak_hours?: number; error?: string; count: number; reboot_count: number };
export type Step = { name: string; step: string; detail?: string; wave?: string };
export type Job = { status: string; mode: string; reboot?: boolean; phase?: string; started: number; soak_until?: number; error?: string; hosts?: Step[]; reboots?: Step[] };
export type Pause = { id: number; start: string; end: string; reason: string };
export type Day = { date: string; label: string; freeze?: Pause | null; entries: { time: string; text: string; kind?: string; host_id?: string }[] };
export type Rollout = {
  plan: Plan;
  job: Job | null;
  days: Day[];
  freezes: Pause[];
  active_freeze: Pause | null;
  not_paused?: string[];
  today: string;
};

/** A pause is on, but these servers could still update by themselves. */
export const notPausedText = (names: string[]) =>
  `Not paused yet: ${names.join(", ")}. ${names.length === 1 ? "Its" : "Their"} own automatic updates can still run. OpsDesk keeps trying.`;
export type FleetRun = {
  host_id: string;
  host_name: string;
  ts: number;
  finished: number;
  kind: string;
  action: string;
  result: string;
  duration_secs: number;
  summary: string;
  actor: string;
};
export type PolicyRow = {
  host_id: string;
  host_name: string;
  kind: string;
  wave: string;
  updates_owner: string;
  policy_id: string;
  policy_name: string;
  os_updates: string;
  window: { start?: string; end?: string };
  auto_reboot: string;
  stacks_mode: string;
  reboot_at?: number; // the planned restart, 0 when none
};
export type FleetStack = { host_id: string; name: string; newer: boolean; updates: string };

export const ACTIVE_JOB = ["running", "soaking", "waiting"];

/** Check all: wait for every server, then name each one that failed. `after` re-reads what did work. */
export async function checkEvery(servers: { host_id?: string | null; name: string }[], check: (hostId: string) => Promise<unknown>, after: () => unknown) {
  const done = await Promise.allSettled(servers.map((s) => check(s.host_id!)));
  const failed = done.flatMap((r, i) => (r.status === "rejected" ? [`${servers[i].name}: ${errMessage(r.reason)}`] : []));
  if (!failed.length) return;
  await after();
  throw new Error(`Could not check ${failed.join("; ")}`);
}

/** The Updates list with that server's row open; `manage` unfolds its policy and choices too. */
export const serverHref = (id: string, manage = false) => `/app/updates?server=${encodeURIComponent(id)}${manage ? "&manage=1" : ""}`;

export function clock(ts: number): string {
  const d = new Date(ts * 1000);
  const same = new Date().toDateString() === d.toDateString();
  const time = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
  return same ? `today ${time}` : `${d.toLocaleDateString([], { weekday: "short", day: "numeric", month: "short" })} ${time}`;
}

export function dayWord(iso: string, today: string): string {
  const d = new Date(`${iso}T12:00:00`);
  const name = d.toLocaleDateString([], { weekday: "short", day: "numeric" });
  return iso === today ? `Today ${d.getDate()}` : name;
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

export type StackRunResult = {
  result?: {
    stacks?: { path?: string; result?: string; reason?: string }[];
  };
};

/** What a stack update really did; failures throw so the caller shows an error with the reason. */
export function stackRunNote(res: unknown, singleName = ""): string {
  const rows = ((res as StackRunResult | null | undefined)?.result?.stacks ?? []) as { path?: string; result?: string; reason?: string }[];
  const failed = rows.filter((s) => s.result === "failed" || s.result === "rolled_back");
  const updated = rows.filter((s) => s.result === "updated").length;
  const unchanged = rows.filter((s) => s.result === "unchanged").length;
  const other = rows.length - updated - unchanged - failed.length;
  const labelOf = (s: { path?: string }) => singleName || (s.path ? s.path.replace(/\/+$/, "").split("/").pop() || s.path : "") || "Stack";
  const failText = failed.map(
    (s) => `${labelOf(s)} ${s.result === "rolled_back" ? "failed and was rolled back" : "failed"}${s.reason ? `: ${s.reason}` : ""}`,
  );
  if (failed.length) {
    if (rows.length === 1) throw new Error(`${failText[0]}.`);
    const parts: string[] = [];
    if (updated) parts.push(`${updated} updated`);
    if (unchanged) parts.push(`${unchanged} already current`);
    if (other) parts.push(`${other} not changed`);
    parts.push(`${failed.length} failed: ${failText.join("; ")}`);
    throw new Error(`${parts.join(", ")}.`);
  }
  if (singleName) {
    if (updated) return `${singleName} updated.`;
    if (unchanged) {
      const why = rows.find((s) => s.result === "unchanged")?.reason;
      return why ? `${singleName} was not updated: ${why}.` : `${singleName} was already current.`;
    }
    const why = rows[0]?.reason;
    return why ? `${singleName} was not updated: ${why}.` : `${singleName} was not updated.`;
  }
  if (updated && !unchanged && !other) {
    return `${updated} container ${updated === 1 ? "stack" : "stacks"} updated.`;
  }
  if (unchanged && !updated && !other) {
    return `${unchanged} ${unchanged === 1 ? "stack was" : "stacks were"} already current.`;
  }
  if (!rows.length) return "No stacks were updated.";
  const parts: string[] = [];
  if (updated) parts.push(`${updated} updated`);
  if (unchanged) parts.push(`${unchanged} already current`);
  if (other) parts.push(`${other} not changed`);
  return `${parts.join(", ")}.`;
}

export function managed(devices: Device[]): Device[] {
  return devices
    .filter((d) => d.managed && !isWindowsPc(d))
    .sort((a, b) => (b.updates?.security ?? 0) - (a.updates?.security ?? 0) || (b.updates?.pending ?? 0) - (a.updates?.pending ?? 0) || a.name.localeCompare(b.name));
}

/** Managed machines (servers and Windows PCs) with packages waiting or a restart needed: the Updates tab count. */
export function waitingCount(devices: Device[]): { servers: number; security: number } {
  const w = devices.filter((d) => d.managed && (d.updates?.pending || d.updates?.reboot));
  return { servers: w.length, security: w.reduce((n, d) => n + (d.updates?.security ?? 0), 0) };
}

/** The one line at the top of Updates, the same on Updates, Schedule and History. */
export function fleetStatus(devices: Device[]): { text: string; tone?: "warn" | "bad" } {
  const machines = devices.filter((d) => d.managed);
  const pending = machines.reduce((n, x) => n + (x.updates?.pending ?? 0), 0);
  const securityPending = machines.reduce((n, x) => n + (x.updates?.security ?? 0), 0);
  const restarts = machines.filter((x) => x.updates?.reboot).length;
  const failed = machines.filter((x) => x.updates && (!x.updates.checked || !x.updates.ok)).length;
  if (!machines.length) return { text: "No managed servers or PCs yet" };
  if (failed === machines.length) return { text: "No machine could be checked", tone: "bad" };
  if (securityPending) return { text: `${plural(securityPending, "security update")} waiting`, tone: "bad" };
  if (pending) return { text: `${plural(pending, "update")} waiting`, tone: "warn" };
  if (restarts) return { text: `${plural(restarts, "server")} need a restart`, tone: "warn" };
  if (failed) return { text: `${plural(failed, "machine")} could not be checked, the rest is up to date`, tone: "warn" };
  return { text: "Everything is up to date" };
}

/** What one server needs, from the last check. `unchecked`: nothing is known yet or the check failed. */
export function need(d: Device, containers: number) {
  const u = d.updates;
  const unchecked = !u || !u.checked || !u.ok;
  const security = unchecked ? 0 : u.security;
  const other = unchecked ? 0 : Math.max(0, u.pending - u.security);
  const restart = !unchecked && u.reboot;
  return { unchecked, security, other, containers, restart, any: security + other + containers > 0 || restart || unchecked };
}

/** One action at a time: busy while it runs, the answer kept for the part that asked. `changes: false` is for reads (a plan): nothing is reloaded. */
export function useRun(after?: () => void | Promise<void>) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  async function run<T>(fn: () => Promise<T>, done?: string | ((r: T) => string), changes = true): Promise<T | undefined> {
    setBusy(true);
    setError("");
    setNote("");
    try {
      const r = await fn();
      const stale = changes ? await refreshAfter(async () => (await Promise.all([load(), loadDeviceJobs()]), await after?.())) : "";
      setNote((typeof done === "function" ? done(r) : (done ?? "Done.")) + stale);
      return r;
    } catch (e) {
      setError(errMessage(e));
      return undefined;
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, note, run, clear: () => (setError(""), setNote("")) };
}
