// The Docker page's rows, for both interfaces: stacks, containers without one, and the uptime check that
// belongs to each stack. Read from what is already there; a check is matched only when it is certain.
import type { Box, Fleet, Server, Stack, Answer } from "../desktop/screens/apps/types";
import { ago } from "./format";
import { serverNow } from "./store";
import type { Device, Service, Tone } from "./types";

export type StackState = { word: "Running" | "Down" | "Slow" | "Crashed" | "Stopped" | "Newer image" | "Checking"; tone: Tone };

export type StackRow = {
  key: string;
  hostId: string;
  hostName: string;
  name: string;
  /** Missing for a compose project that is not in the server's stacks folder. */
  stack?: Stack;
  /** Undefined until the server has said which containers it runs. */
  containers?: Box[];
  checks: Service[];
  state: StackState;
  /** The last update's trouble, beside the state. */
  note: string;
};
export type LooseBox = { key: string; hostId: string; hostName: string; box: Box };
export type DockerRows = { stacks: StackRow[]; loose: LooseBox[]; other: Service[] };

export const stackRowKey = (hostId: string, name: string) => `stack:${hostId}\u0000${name}`;

const BROKEN = ["crashed", "unhealthy", "restarting", "dead"];
const UP = ["running", "starting", "unhealthy", "restarting"];
const RANK: Record<string, number> = { bad: 0, warn: 1, ok: 2, wait: 3, idle: 4 };

export function stackState(containers: Box[] | undefined, checks: Service[], stack?: Stack): StackState {
  const live = checks.filter((c) => c.state.key !== "paused");
  if (containers?.some((c) => BROKEN.includes(c.word))) return { word: "Crashed", tone: "bad" };
  if (live.some((c) => c.state.key === "down")) return { word: "Down", tone: "bad" };
  if (containers && !containers.some((c) => UP.includes(c.word))) return { word: "Stopped", tone: "idle" };
  if (live.some((c) => c.state.key === "slow")) return { word: "Slow", tone: "warn" };
  if (stack?.newer) return { word: "Newer image", tone: "warn" };
  return containers ? { word: "Running", tone: "ok" } : { word: "Checking", tone: "wait" };
}

const publishes = (box: Box, port: number) =>
  (box.open ?? []).includes(port) ||
  box.ports.some((p) => {
    const [from, to = from] = p.split("-").map(Number);
    return port >= from && port <= to;
  });

/** The addresses a check can name a server by. */
function addressesOf(hostId: string, devices: Device[]): string[] {
  const d = devices.find((x) => x.host_id === hostId || x.id === hostId);
  if (!d) return [];
  return [d.address, d.vpn?.ip ?? "", ...(d.this_server ? ["127.0.0.1", "localhost"] : [])].filter(Boolean).map((a) => a.toLowerCase());
}

export function dockerRows(services: Service[], devices: Device[], fleet: Fleet | null, servers: Server[] | null, answers: Record<string, Answer>): DockerRows {
  const names = new Map<string, string>((servers ?? []).map((s) => [s.host_id, s.name]));
  for (const s of fleet?.stacks ?? []) if (!names.has(s.host_id)) names.set(s.host_id, s.host_name);
  const stacks = new Map<string, Omit<StackRow, "state" | "note">>();
  const loose: LooseBox[] = [];
  for (const [hostId, hostName] of names) {
    const answer = answers[hostId];
    // An answer that is only an error says nothing about what runs.
    const boxes = answer && !(answer.error && !answer.containers.length) ? answer.containers : undefined;
    for (const st of (fleet?.stacks ?? []).filter((s) => s.host_id === hostId)) {
      stacks.set(stackRowKey(hostId, st.name), { key: stackRowKey(hostId, st.name), hostId, hostName, name: st.name, stack: st, containers: boxes?.filter((c) => c.stack === st.name), checks: [] });
    }
    for (const box of boxes ?? []) {
      if (!box.stack) {
        loose.push({ key: `container:${hostId}\u0000${box.name}`, hostId, hostName, box });
        continue;
      }
      const key = stackRowKey(hostId, box.stack);
      if (!stacks.has(key)) stacks.set(key, { key, hostId, hostName, name: box.stack, containers: boxes!.filter((c) => c.stack === box.stack), checks: [] });
    }
  }
  const addresses = new Map([...names.keys()].map((id) => [id, addressesOf(id, devices)]));
  const other: Service[] = [];
  for (const check of services) {
    const target = check.target.toLowerCase();
    const hosts = [...addresses].filter(([, at]) => at.includes(target)).map(([id]) => id);
    let owner: Omit<StackRow, "state" | "note"> | undefined;
    if (hosts.length === 1 && check.port > 0 && ["http", "https", "tcp"].includes(check.kind)) {
      const boxes = (answers[hosts[0]]?.containers ?? []).filter((c) => publishes(c, check.port));
      const found = [...new Set(boxes.map((c) => c.stack))];
      if (found.length === 1 && found[0]) owner = stacks.get(stackRowKey(hosts[0], found[0]));
    }
    if (owner) owner.checks.push(check);
    else other.push(check);
  }
  const rows = [...stacks.values()].map((r) => {
    const last = r.stack?.last_run.result;
    return { ...r, state: stackState(r.containers, r.checks, r.stack), note: last === "failed" ? "Last update failed" : last === "rolled_back" ? "Rolled back" : "" };
  });
  const rank = (r: StackRow) => (r.note ? 0 : (RANK[r.state.tone] ?? 5));
  rows.sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name) || a.hostName.localeCompare(b.hostName));
  loose.sort((a, b) => (RANK[a.box.tone] ?? 5) - (RANK[b.box.tone] ?? 5) || a.box.name.localeCompare(b.box.name));
  other.sort((a, b) => (RANK[a.state.tone] ?? 5) - (RANK[b.state.tone] ?? 5) || a.name.localeCompare(b.name));
  return { stacks: rows, loose, other };
}

/** "1 stack down · 4 running", or how many run: the same words on Home and on the Docker page. */
export function stacksHeadline(rows: StackRow[]): string {
  const bad = rows.filter((r) => r.state.tone === "bad" || r.note).length;
  const running = rows.filter((r) => r.state.word === "Running" || r.state.word === "Newer image" || r.state.word === "Slow").length;
  if (bad) {
    const first = bad === 1 ? "1 stack down" : `${bad} stacks down`;
    return running ? `${first} · ${running} running` : first;
  }
  if (!rows.length) return "No stacks";
  return running === rows.length ? `All ${rows.length} ${rows.length === 1 ? "stack is" : "stacks are"} running` : `${running} of ${rows.length} stacks running`;
}

/** Warning line when active uptime checks have not run in over 10 minutes. */
export function checksStaleNote(services: Service[]): string {
  const live = services.filter((s) => s.state.key !== "paused" && s.checked > 0);
  if (!live.length) return "";
  const newest = Math.max(...live.map((s) => s.checked));
  if (serverNow() - newest <= 600) return "";
  return `Checks stopped ${ago(newest)}`;
}

/** Why a whole stack may not be restarted from OpsDesk today, or empty if allowed. */
export function whyNoRestart(row: StackRow): string {
  const boxes = row.containers;
  if (!boxes || !boxes.length) return "";
  if (boxes.some((c) => c.own)) return "Not restarted from here: this stack includes OpsDesk itself.";
  if (row.stack?.updates === "self") return "Not restarted from here: it updates and manages itself.";
  if (row.stack?.locked) return `Not restarted from here: ${row.stack.locked}.`;
  return "";
}

/** Confirmation text shown before restarting a whole stack. */
export function restartAskText(row: StackRow): string {
  const n = row.containers?.length ?? 0;
  return n === 1
    ? "Its container stops and starts again."
    : `Its ${n} containers stop and start again, one after the other.`;
}
