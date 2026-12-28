// Tiny store, API helpers, and plain-English formatting for Backups.
import { useEffect, useRef, useState } from "preact/hooks";
import { ApiFailure, read } from "../../api";
import { failText } from "../../crash";
import { ago, bytes, dur } from "../../format";
import { onHello, serverNow } from "../../store";
import { type Device, isWindowsPc, type Tone } from "../../types";
import type { BackupView, Plan, Run } from "./types";
import { KIND_LABEL, WEEKDAYS } from "./types";

let state: BackupView | null = null;
let loadError = "";
let loaded = false;
let loading: Promise<BackupView | null> | null = null;
let wanted = false;
let wired = false;
const listeners = new Set<() => void>();

function wire() {
  if (wired) return;
  wired = true;
  onHello(() => {
    if (wanted) void loadBackups();
  });
}

function emit() {
  for (const fn of listeners) fn();
}

export function loadBackups(): Promise<BackupView | null> {
  if (loading) return loading;
  loading = read<BackupView>("backup_plans.view")
    .then((r) => {
      state = r;
      loadError = "";
      loaded = true;
      emit();
      return r;
    })
    .catch((e) => {
      loadError = failText(e);
      loaded = true;
      emit();
      return null;
    })
    .finally(() => {
      loading = null;
    });
  return loading;
}

function useSub(fetchIfNeeded: boolean) {
  const [, tick] = useState(0);
  useEffect(() => {
    const on = () => tick((n) => n + 1);
    listeners.add(on);
    wire();
    if (fetchIfNeeded && !wanted) {
      wanted = true;
      void loadBackups();
    }
    return () => void listeners.delete(on);
  }, [fetchIfNeeded]);
}

/** Whether any backup plan failed or is late (for the red dot in the menu). */
export function useBackupBad(): boolean {
  useSub(true);
  if (!state) return false;
  return state.plans.some((p) => p.state === "failed" || p.state === "late");
}

/** Shared backup overview data; refreshes when the page becomes visible again. */
export function useBackupView() {
  useSub(false);
  const reloadRef = useRef(loadBackups);
  useEffect(() => {
    wanted = true;
    void reloadRef.current();
    const onVisible = () => {
      if (!document.hidden) void reloadRef.current();
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => document.removeEventListener("visibilitychange", onVisible);
  }, []);
  return { data: state, error: loadError, loaded, reload: loadBackups };
}

/** Managed Linux servers only (Windows PCs are never offered for backups). */
export function linuxServers(devices: Device[]): Device[] {
  // "local" is this container, not a machine OpsDesk can sign in to; its host is in the list as a server.
  return devices.filter((d) => d.managed && d.host_id && d.host_id !== "local" && !isWindowsPc(d));
}

/** The stacks without a backup: a new backup starts at the first one. */
export const unprotectedStacks = () => state?.unprotected ?? [];

/** Plain-English error message, with the required wording for same_disk. */
export function backupErr(e: unknown): string {
  if (e instanceof ApiFailure && e.error.code === "same_disk") {
    return "That is the same disk. If it dies, both are gone.";
  }
  return failText(e);
}

/** Percentage 0..100, safe for SVG width attributes (no inline styles). */
export function pct(done: number, total: number): number {
  if (!total || total <= 0) return 0;
  return Math.max(0, Math.min(100, Math.round((done / total) * 100)));
}

export function fmtSize(n: number): string {
  return bytes(Math.max(0, n || 0));
}

export function fmtTime(ts: number): string {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleString(undefined, {
    day: "numeric",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function fmtNext(ts: number, paused: boolean): string {
  if (paused) return "Paused";
  if (!ts) return "Not scheduled";
  const diff = ts - serverNow();
  if (diff <= 60) return "Soon";
  if (diff < 3600) return `In ${Math.round(diff / 60)} min`;
  if (diff < 86400) return `In ${Math.round(diff / 3600)} h`;
  const d = new Date(ts * 1000);
  const tomorrow = new Date((serverNow() + 86400) * 1000);
  const time = d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  if (d.toDateString() === tomorrow.toDateString()) return `Tomorrow, ${time}`;
  return d.toLocaleString(undefined, { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
}

export function fmtSchedule(p: Pick<Plan, "every" | "weekday" | "at">): string {
  if (p.every === "week") {
    const day = WEEKDAYS[p.weekday] ?? WEEKDAYS[0];
    return `Every ${day} at ${p.at}`;
  }
  return `Every day at ${p.at}`;
}

export function fmtKeep(p: Pick<Plan, "daily" | "weekly" | "monthly">): string {
  return `${p.daily} daily, ${p.weekly} weekly, ${p.monthly} monthly`;
}

export function phaseText(phase: string, kind: Run["kind"] = "backup"): string {
  if (kind === "check") return "Testing copies";
  if (kind === "restore") {
    if (phase === "stopping") return "Stopping stack";
    if (phase === "starting") return "Starting stack";
    return "Restoring files";
  }
  if (phase === "first") return "Copying files";
  if (phase === "stopping") return "Stopping stack briefly";
  if (phase === "changes") return "Copying last changes";
  if (phase === "starting") return "Starting stack";
  return "Copying";
}

export function activeRunFor(plan: Plan, running: Run[]): Run | null {
  return running.find((r) => r.plan_id === plan.id) ?? (plan.last && (plan.last.result === "running" || plan.last.result === "waiting") ? plan.last : null);
}

export function planWhat(p: Plan): string {
  if (p.kind === "opsdesk") return "Settings, devices and keys";
  if (p.kind === "stack") return `${p.stack || "Docker stack"} on ${p.host_name}`;
  const count = p.paths.length;
  const word = count === 1 ? "1 folder" : `${count} folders`;
  return `${word} on ${p.host_name}`;
}

export function planStateInfo(plan: Plan, running: Run[]): { tone: Tone; label: string; progress?: { done: number; total: number } } {
  const active = activeRunFor(plan, running);
  if (plan.state === "running" || active) {
    const verb = active ? phaseText(active.phase, active.kind) : "Copying";
    if (active && active.total > 0) {
      return {
        tone: "wait",
        label: `${verb} ${fmtSize(active.done)} of ${fmtSize(active.total)}`,
        progress: { done: active.done, total: active.total },
      };
    }
    return {
      tone: "wait",
      label: active?.result === "waiting" ? "Waiting to start" : `${verb}…`,
    };
  }
  if (plan.state === "paused" || plan.paused) {
    return { tone: "idle", label: "Paused" };
  }
  if (plan.state === "failed") {
    const why = plan.problem || plan.last?.text || "check history";
    return { tone: "bad", label: `Failed: ${why}` };
  }
  if (plan.state === "late") {
    if (plan.last_ok) {
      const days = Math.max(1, Math.floor((serverNow() - plan.last_ok) / 86400));
      return { tone: "bad", label: days === 1 ? "Late: no copy for 1 day" : `Late: no copy for ${days} days` };
    }
    return { tone: "bad", label: "Late: no copy yet" };
  }
  if (plan.state === "ok") {
    return { tone: "ok", label: plan.last_ok ? `Fine, ${ago(plan.last_ok)}` : "Fine" };
  }
  return { tone: "idle", label: "No copy yet" };
}

export function lastTestText(p: Plan): string {
  if (!p.checked) return "Not tested yet";
  if (p.check_ok) return `Tested ${ago(p.checked)}: files came back intact`;
  return `Test failed ${ago(p.checked)}`;
}

export function pageStatus(data: BackupView | null): { text: string; tone?: "warn" | "bad" } {
  if (!data) return { text: "" };
  const n = data.plans.length;
  if (n === 0) return { text: "No backups set up yet" };
  const running = data.running.length;
  const failed = data.plans.filter((p) => p.state === "failed").length;
  const late = data.plans.filter((p) => p.state === "late").length;
  const word = n === 1 ? "1 backup" : `${n} backups`;
  if (!data.key.saved) return { text: `${word}, paused until you save the recovery key`, tone: "warn" };
  if (failed > 0) return { text: `${failed} ${failed === 1 ? "backup" : "backups"} failed`, tone: "bad" };
  if (late > 0) return { text: `${late} ${late === 1 ? "backup is" : "backups are"} late`, tone: "bad" };
  if (running > 0) return { text: `${word}, ${running === 1 ? "1 running now" : `${running} running now`}` };
  const paused = data.plans.filter((p) => p.paused || p.state === "paused").length;
  if (paused === n) return { text: `${word}, all paused` };
  if (paused > 0) return { text: `${word}, ${paused} paused` };
  return { text: `${word}, all fine` };
}

export function runKindLabel(kind: Run["kind"]): string {
  if (kind === "check") return "Test";
  if (kind === "restore") return "Restore";
  return "Backup";
}

export function runResultInfo(result: Run["result"]): { tone: Tone; label: string } {
  if (result === "ok") return { tone: "ok", label: "Fine" };
  if (result === "failed") return { tone: "bad", label: "Failed" };
  if (result === "stopped") return { tone: "idle", label: "Stopped" };
  if (result === "running") return { tone: "wait", label: "Running" };
  return { tone: "idle", label: "Waiting" };
}

export function fmtDur(r: Run): string {
  if (r.secs > 0) return dur(r.secs);
  if (r.started && r.ended && r.ended > r.started) return dur(r.ended - r.started);
  return "—";
}

export function kindShort(kind: Plan["kind"]): string {
  return KIND_LABEL[kind];
}
