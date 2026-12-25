// Shapes returned by patching.overview (stored data only) and the small formatters the page shares.
import { ago, dur } from "../../format";
import { serverNow } from "../../store";
import type { Device } from "../../types";

export type OvRisk = { key: string; label: string; reason: string };
export type OvPackage = {
  name: string;
  source?: string;
  current: string;
  new: string;
  security: boolean;
  origin: string;
  changelog: string;
  risks: OvRisk[];
  touches: string;
  waiting_since: number;
};
export type OvUpdate = {
  id: string;
  title: string;
  kb: string;
  kind: string;
  size: number;
  restart: boolean;
  downloaded: boolean;
  since: number;
  app_update?: boolean;
};
export type OvContainer = {
  host_id: string;
  host_name: string;
  image: string;
  running: string;
  available: string;
  newer: boolean;
  stack: string;
  path: string;
  updates_by: string;
  locked: string;
  last_updated: number;
  checked_at: number;
};
export type OvInstall = {
  state: string;
  done: number;
  total: number;
  error: string;
  warning?: string;
  reboot: boolean;
  started: number;
  finished: number;
  ids?: string[];
};
export type OvRecentUpdate = { title: string; kb: string; at: number; ok: boolean; code: string };
export type OvLastInstall = { at: number; count: number | null; duration_secs: number; result: string; summary: string };
export type OvLastRun = { at: number; count: number | null; packages: string[]; duration_secs: number; result: string; kind: string };
export type OvServer = {
  host_id: string;
  name: string;
  kind: string;
  is_windows: boolean;
  is_local: boolean;
  system: string;
  supported: boolean;
  unsupported_reason: string;
  support: { known: boolean; ended: boolean; ends: string; release: string };
  checked: number;
  ok: boolean;
  error: string;
  /** Its Proxmox guest was deleted: the sentence that says so. */
  gone?: string;
  stale: boolean;
  age: number;
  offline: boolean;
  offline_since: number;
  windows_sent: boolean | null;
  can_install: boolean | null;
  install: OvInstall | null;
  recent?: OvRecentUpdate[];
  active_hours?: number[] | null;
  app?: string;
  pending: { known: boolean; security: number | null; other: number | null; containers: number | null; total: number | null };
  waiting_since: number;
  restart: {
    required: boolean;
    restarting?: number; // when a restart was sent that has not ended yet
    since: number;
    reason: string;
    packages: string[];
    kernel_running: string;
    kernel_installed: string;
    services: string[];
    services_known: boolean;
    containers: { kind?: string; name: string }[];
  };
  booted_at: number;
  last_install: OvLastInstall | null;
  last_runs: OvLastRun[];
  next_auto: number;
  next_note: string;
  safe_copy: { possible: boolean; reason?: string; pve_host_name?: string; soak_days?: number };
  packages: OvPackage[];
  updates: OvUpdate[];
  containers: OvContainer[];
  due_stacks: { path: string; name: string; updates: string; newer: boolean }[];
  auto: { enabled: boolean; start: string; end: string; offset: number | null; zone?: string; what: string; rule: string; restart: string };
  policy: { os_updates: string; updates_owner: string; security_stale_days: number; reboot_stale_days: number; stacks_rollback: boolean };
  freeze: { id?: number; start?: string; end?: string; reason?: string } | null;
  security_since: number;
  unresolved_failure: { run_id: number; kind: string; result: string; at: number; summary: string } | null;
  space: { root_free_mb: number | null; boot_free_mb: number | null };
};
export type OvAttention = {
  id: string;
  kind: string;
  tone: string;
  text: string;
  host_id: string;
  action: { label: string; kind: string; host_id: string };
};
export type OvFacts = {
  security: { count: number; oldest: number };
  other: { count: number };
  containers: { count: number };
  restarts: { count: number; longest: number };
  last_failure: { host_id: string; host_name: string; at: number; summary: string } | null;
  next_install: { host_id: string; host_name: string; at: number } | null;
  cves?: { open: number; fixable: number; attacked: number; no_fix?: number };
};
export type OvPackageRow = {
  key: string;
  kind: "linux" | "windows" | "app";
  name: string;
  title: string;
  kb: string;
  new: string;
  security: boolean;
  servers: { host_id: string; name: string }[];
  waiting_since: number;
  risks: OvRisk[];
  touches: string;
  changelog: string;
  restart: boolean;
};
export type OvComing = {
  ts: number;
  time: string;
  kind: string;
  what: string;
  paused: boolean;
  days?: string;
  dates?: string[];
  host_ids: string[];
  host_names: string[];
  server: string;
};
export type OvRun = {
  host_id: string;
  host_name: string;
  ts: number;
  kind: string;
  what: string;
  packages: number | null;
  took: number;
  result: string;
  who: string;
  bad: boolean;
  failed_why: string;
};
export type OvHistory = {
  available: boolean;
  weeks: { start: number; label: string; runs: number; failed: number; current?: boolean }[];
  runs: number;
  failed: number;
  packages: number;
};
export type OvData = {
  time: number;
  facts: OvFacts;
  attention: OvAttention[];
  servers: OvServer[];
  packages: OvPackageRow[];
  containers: OvContainer[];
  coming_up: OvComing[];
  lately: OvRun[];
  history: OvHistory;
};

export const serverWindow = (ts: number): string => {
  if (!ts) return "unknown";
  const s = Math.max(0, serverNow() - ts);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  if (s < 86400) return `${Math.floor(s / 3600)} h`;
  const d = Math.floor(s / 86400);
  return `${d} day${d === 1 ? "" : "s"}`;
};
export const waitSince = (ts: number): string => (ts ? serverWindow(ts) : "unknown");
export const installedWhen = (ts: number): string => (ts ? ago(ts) : "never");
export const tookText = (secs: number): string => (secs ? dur(secs) : "unknown");
export const kindWord = (kind: string): string =>
  ({ security: "Security", quality: "Quality", feature: "Feature", driver: "Driver", defender: "Defender", other: "Other" })[kind] ?? kind;

export function deviceForHost(devices: Device[], hostId: string): Device | undefined {
  return devices.find((d) => d.host_id === hostId);
}
export function deviceHref(devices: Device[], hostId: string, path = ""): string {
  const d = deviceForHost(devices, hostId);
  return `/app/devices/${encodeURIComponent(d?.id ?? `host-${hostId}`)}${path}`;
}

export function dayLabel(ts: number): string {
  const now = new Date(serverNow() * 1000);
  const d = new Date(ts * 1000);
  const same = d.toDateString() === now.toDateString();
  const tomorrow = new Date(now);
  tomorrow.setDate(now.getDate() + 1);
  if (same) return "Today";
  if (d.toDateString() === tomorrow.toDateString()) return "Tomorrow";
  return d.toLocaleDateString([], { weekday: "short", day: "numeric", month: "short" });
}
export function timeLabel(ts: number): string {
  return new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
}
