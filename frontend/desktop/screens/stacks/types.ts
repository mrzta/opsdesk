// The shapes of the stacks API (opsdesk/core/stacks.py) and small helpers shared by this screen's parts.
import { ApiFailure } from "../../../src/api";
import type { VaultRef } from "../../../src/views/vault/pick";

export type Server = { host_id: string; name: string };
export type ContainerRow = { name: string; service: string; state: string; status: string; own?: boolean };
export type StackRow = { name: string; folder: string; containers: ContainerRow[] };
export type StackDetail = {
  folder: string;
  compose: string;
  env_keys: string[];
  containers: ContainerRow[];
  vault_refs: Record<string, VaultRef>;
};
export type ServiceRow = { name: string; image: string; ports: string[] };
export type Found = { services: ServiceRow[]; images: string[]; risks: string[]; problems: string[]; exists: boolean };
export type Up = {
  started: boolean;
  reason: string;
  output: string;
  containers: ContainerRow[];
  restored: boolean;
  vault_note: string;
};
export type Tone = "good" | "warn" | "bad" | "idle";

/** The code of a refusal, such as "risks_not_accepted"; "" for anything else. */
export function errCode(e: unknown): string {
  return e instanceof ApiFailure ? e.error.code : "";
}

/** The extra list a refusal carries: the current risks, or the ports that are taken. */
export function errList(e: unknown, key: "risks" | "problems"): string[] {
  if (!(e instanceof ApiFailure)) return [];
  const value = e.error[key];
  return Array.isArray(value) ? value.map(String) : [];
}

export function toneOf(state: string): Tone {
  const s = state.toLowerCase();
  if (s === "running") return "good";
  if (s === "restarting" || s === "starting" || s === "unhealthy" || s === "paused") return "warn";
  if (s === "dead") return "bad";
  return "idle";
}

export function runningCount(containers: ContainerRow[]): number {
  return containers.filter((c) => c.state === "running").length;
}

/** One word for a stack's state, from its containers. */
export function stackState(containers: ContainerRow[]): { text: string; tone: Tone } {
  if (!containers.length) return { text: "No containers", tone: "idle" };
  const running = runningCount(containers);
  if (running === containers.length) return { text: "Running", tone: "good" };
  if (containers.some((c) => toneOf(c.state) === "bad")) return { text: "Not running well", tone: "bad" };
  if (running > 0) return { text: `${running} of ${containers.length} running`, tone: "warn" };
  if (containers.some((c) => toneOf(c.state) === "warn")) return { text: "Starting", tone: "warn" };
  return { text: "Stopped", tone: "idle" };
}

// The limits the server keeps (opsdesk/helper.py), shown before it has to refuse.
export const COMPOSE_MAX = 64 * 1024;
export const ENV_MAX = 16 * 1024;

export function bytes(text: string): number {
  return new TextEncoder().encode(text).length;
}
