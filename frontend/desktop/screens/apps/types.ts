// Types and small helpers shared by the Apps screen.
import type { Service, Tone } from "../../../src/types";

export type Server = { host_id: string; name: string };
export type Box = {
  name: string;
  image: string;
  status: string;
  tone: "ok" | "bad" | "idle";
  word: string;
  ports: string[];
  open?: number[];
  created: string;
  stack: string;
  own: boolean;
  cpu?: string;
  mem?: string;
};
export type Answer = { docker: boolean; containers: Box[]; error?: string };
export type StackImage = {
  name: string;
  local: string;
  registry: string;
  newer: boolean;
  checked: number;
};
export type Stack = {
  host_id: string;
  host_name: string;
  path: string;
  name: string;
  updates: "auto" | "off" | "self";
  locked: string;
  reason: string;
  newer: boolean;
  images: StackImage[];
  last_run: { finished_at?: number; result?: string };
};
export type Fleet = { stacks: Stack[]; hosts: number; hosts_without: string[]; checked: number };
export type History = {
  uptime: Record<"24h" | "7d" | "30d" | "90d", number | null>;
  days: [number, number | null][];
  times: [number, number | null, number][];
  outages: { started: number; ended: number; detail: string }[];
};
export type Line = [string, string];
export type Act = "start" | "stop" | "restart";
export type Found = { name: string; address: string; insecure: boolean; expected: string };

export const RECORDS = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "PTR", "SRV", "SOA", "CAA"];

export const isWeb = (s: Service) => s.kind === "http" || s.kind === "https";
export const webAddress = (s: Service) =>
  `${s.kind}://${s.target.includes(":") ? `[${s.target}]` : s.target}${s.port === (s.kind === "https" ? 443 : 80) ? "" : `:${s.port}`}${s.path === "/" ? "" : s.path}`;
export const targetOf = (s: Service) =>
  isWeb(s) ? webAddress(s) : s.kind === "tcp" ? `${s.target}:${s.port}` : s.kind === "dns" ? `${s.record} ${s.target}` : s.target;
export const openLink = (s: Service) => s.link || (isWeb(s) ? webAddress(s) : "");
export const hostOnly = (link: string) => link.replace(/^https?:\/\//, "").replace(/\/.*$/, "");
export const cap = (s: string) => (s ? s[0].toUpperCase() + s.slice(1) : s);
export const up = (c: Box) => c.word === "running" || c.word === "starting" || c.word === "unhealthy" || c.word === "restarting";
export const shortDigest = (d: string) => (d ? d.replace("sha256:", "").slice(0, 12) : "—");
export const pct = (n: number | null | undefined) => (n == null ? "—" : `${n === 100 ? "100" : n.toFixed(n > 99 ? 2 : 1)}%`);
export const stamp = (ts: number) => (ts ? new Date(ts * 1000).toLocaleString() : "");
export const clock = (ts: number) =>
  new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
export const dayLabel = ([ts, p]: [number, number | null]) =>
  `${new Date(ts * 1000).toLocaleDateString([], { day: "numeric", month: "short" })}: ${p == null ? "not measured" : `${pct(p)} up`}`;
export const RESULT_NAMES: Record<string, string> = {
  ok: "Updated",
  updated: "Updated",
  unchanged: "Already current",
  failed: "Failed",
  rolled_back: "Rolled back",
};

export const TONE_RANK: Record<string, number> = { bad: 0, warn: 1, ok: 2, wait: 3, idle: 4 };
export function toneRank(t: Tone | string): number {
  return TONE_RANK[t] ?? 9;
}
export function checkTone(s: Service): Tone {
  return s.state.tone;
}
export function stackTone(s: Stack): Tone {
  if (s.last_run.result === "failed" || s.last_run.result === "rolled_back") return "bad";
  return s.newer ? "warn" : "ok";
}
export function stackLabel(s: Stack): string {
  if (s.last_run.result === "failed") return "Last update failed";
  if (s.last_run.result === "rolled_back") return "Rolled back";
  return s.newer ? "Newer image" : "Current";
}
export function containerAddress(hostAddress: string, c: Box): string {
  const port = c.ports.find((p) => /^\d+$/.test(p));
  if (!hostAddress || !port) return "";
  return `${port === "443" ? "https" : "http"}://${hostAddress}:${port}`;
}
export function decodePart(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}
