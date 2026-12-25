// A machine's health page, without any drawing: what needs attention and what causes it, the order of the
// busiest programs, and the services in one sentence. The website and the Windows app each draw this.
import type { DeviceHealth, DiskRow, HostAlertRow, LiveMetricsPayload, ProcessRow } from "../../device-store";
import { ago, bytes } from "../../format";
import { isWindowsPc, type Device, type RulesForm, type Tone } from "../../types";

export type Program = ProcessRow & { key: string };
export type By = "cpu" | "mem";
export type Service = { name: string; state: string };

export const DRIVE_WORD = { ok: "Healthy", warn: "Problem", bad: "Failing", unknown: "No report" } as const;
export const RANGE_TITLE: Record<string, string> = { "1h": "Last hour", "24h": "Last 24 hours", "7d": "Last 7 days" };

/** The newest reading: the live one while it arrives, else what was stored. */
export function readMachine(device: Device, health: DeviceHealth | null, live: LiveMetricsPayload | undefined) {
  const seen: Record<string, number> = {};
  const programs: Program[] = (live?.processes ?? health?.processes ?? []).map((p) => {
    const name = String(p.name || "");
    const app = p.app ? String(p.app) : undefined;
    const id = `${name}/${app ?? ""}`;
    seen[id] = (seen[id] ?? 0) + 1;
    return { key: `${id}/${seen[id]}`, name, app, cpu: Math.round(Number(p.cpu || 0) * 10) / 10, mem: Number(p.mem || 0) };
  });
  const load = live?.load ?? health?.load;
  return {
    programs,
    services: (live?.services ?? health?.services ?? []).map((s): Service => ({ name: String(s.name || ""), state: String(s.state || "unknown") })),
    disks: live?.disk?.mounts ?? health?.disks ?? [],
    cpu: live?.cpu ?? device.metrics?.cpu.value ?? null,
    mem: live?.mem?.pct ?? health?.mem.pct ?? device.metrics?.mem.value ?? null,
    memUsed: Number(live?.mem?.used ?? health?.mem.used ?? 0),
    memTotal: Number(live?.mem?.total ?? health?.mem.total ?? 0),
    disk: live?.disk?.root?.pct ?? live?.disk?.mounts?.[0]?.pct ?? device.metrics?.disk.value ?? null,
    load: load ? { one: Number(load.one || 0), five: Number(load.five || 0), fifteen: Number(load.fifteen || 0) } : null,
    vcpus: device.facts.vcpus || 0,
  };
}
export type Reading = ReturnType<typeof readMachine>;

/** A limit from this machine's alert rules, when they are loaded. */
export function limit(rules: RulesForm | undefined, key: string): number | null {
  const n = Number(rules?.[key]);
  return rules?.[key] && Number.isFinite(n) ? n : null;
}

export function loadLimit(rules: RulesForm | undefined, vcpus: number): number | null {
  const mult = limit(rules, "load_mult");
  return mult !== null && vcpus ? Math.round(mult * vcpus * 10) / 10 : null;
}

export type Cause = { key: string; label: string; share: number; text: string };

/** Programs well known to be harmless and temporary. Facts only: no guesses for others. */
const KNOWN: Record<string, string> = {
  "Plex Transcoder": "Plex is converting a video for someone who is watching. It stops when they stop.",
};

// A program below this share of the whole machine does not explain a high reading.
const SHOWS = { cpu: 10, mem: 5 };

function causes(r: Reading, by: By): { causes: Cause[]; note: string } {
  const share = (p: Program) => (by === "cpu" ? p.cpu : r.memTotal ? (p.mem / r.memTotal) * 100 : 0);
  const top = [...r.programs].sort((a, b) => share(b) - share(a)).filter((p) => share(p) >= SHOWS[by]).slice(0, 3);
  if (!r.programs.length) return { causes: [], note: "" };
  if (!top.length) return { causes: [], note: "No single program stands out." };
  return {
    causes: top.map((p) => ({
      key: p.key,
      label: p.app ? `${p.name}, in ${p.app}` : p.name,
      share: Math.min(100, share(p)),
      text: by === "cpu" ? `${Math.round(share(p))}%` : `${Math.round(share(p))}% (${bytes(p.mem)})`,
    })),
    note: [...new Set(top.map((p) => KNOWN[p.name]).filter(Boolean))].join(" "),
  };
}

export type Problem = {
  id: string;
  title: string;
  tone: Extract<Tone, "warn" | "bad" | "idle">;
  value: string;
  since: string;
  ack?: string; // the alert's key, while it can be acknowledged
  causes?: Cause[];
  note?: string;
  mounts?: { mount: string; free: string }[];
  lines?: string[];
  install?: boolean;
};

function since(a: HostAlertRow): string {
  const from = `Started ${ago(a.opened_at)}.`;
  if (a.acked) return `${from} Acknowledged${a.acked_by ? ` by ${a.acked_by}` : ""}. Stays quiet until it is over.`;
  const minutes = Math.round(a.wait_secs / 60);
  return a.pending && minutes ? `${from} You are told if it lasts ${minutes} ${minutes === 1 ? "minute" : "minutes"}.` : from;
}

const against = (now: string, max: number | null, unit = "") => (now && max !== null ? `${now}, limit ${max}${unit}` : now);
const percent = (name: string, v: number | null) => (v === null ? "" : `${name} ${Math.round(v)}%`);

function alertProblem(a: HostAlertRow, r: Reading, rules: RulesForm | undefined): Problem {
  const p: Problem = { id: `a-${a.key}`, title: a.title, tone: a.acked ? "idle" : a.pending ? "warn" : "bad", value: "", since: since(a), ack: a.acked ? undefined : a.key };
  if (a.key === "cpu") return { ...p, value: against(percent("CPU", r.cpu), limit(rules, "cpu"), "%"), ...causes(r, "cpu") };
  if (a.key === "load") return { ...p, value: against(r.load ? `Load ${r.load.one.toFixed(2)}` : "", loadLimit(rules, r.vcpus)), ...causes(r, "cpu") };
  if (a.key === "mem") return { ...p, value: against(percent("Memory", r.mem), limit(rules, "mem"), "%"), ...causes(r, "mem") };
  if (a.key === "disk" || a.key === "disk_critical") {
    const max = limit(rules, a.key === "disk" ? "disk_warn" : "disk_critical");
    const fullest = [...r.disks].sort((x, y) => y.pct - x.pct);
    const over = fullest.filter((d, i) => i === 0 || (max !== null && d.pct >= max));
    return {
      ...p,
      value: fullest[0] ? against(`${fullest[0].mount} is ${Math.round(fullest[0].pct)}% full`, max, "%") : "",
      mounts: over.map((d: DiskRow) => ({ mount: d.mount, free: `${bytes(Math.max(0, d.total - d.used))} free of ${bytes(d.total)}` })),
    };
  }
  return p;
}

/** Everything that needs someone: alerts (acknowledged ones after the others), then the drives. */
export function problems(device: Device, health: DeviceHealth | null, r: Reading, rules: RulesForm | undefined): Problem[] {
  const out = (health?.alerts ?? []).map((a) => alertProblem(a, r, rules));
  // Over a limit, but not long enough yet for an alert: say what causes it already.
  const over: [string, string, number | null, number | null][] = [
    ["cpu", "CPU is high", r.cpu, limit(rules, "cpu")],
    ["load", "Load is high", r.load?.one ?? null, loadLimit(rules, r.vcpus)],
    ["mem", "Memory is nearly full", r.mem, limit(rules, "mem")],
  ];
  for (const [key, title, now, max] of over) {
    if (now === null || max === null || now < max || health?.alerts.some((a) => a.key === key)) continue;
    if (key === "load" && out.some((p) => p.id === "a-cpu")) continue; // the same programs, said once
    out.push({ ...alertProblem({ key, title, acked: false, acked_by: "", opened_at: 0, pending: true, wait_secs: 0 }, r, rules), since: "", ack: undefined });
  }
  out.sort((a, b) => Number(a.tone === "idle") - Number(b.tone === "idle"));
  const drives = health?.drives;
  const real = drives?.drives.filter((d) => d.kind !== "virtual") ?? [];
  if (drives && !drives.tool && real.length) {
    out.push({ id: "smart", title: "Drives cannot report their health", tone: "warn", value: "", since: `Install smartmontools on ${device.name} to read the drives' own health reports.`, install: true });
  }
  for (const p of drives?.pools ?? []) {
    if (p.tone !== "ok") out.push({ id: `p-${p.name}`, title: `Storage pool ${p.name}`, tone: p.tone, value: DRIVE_WORD[p.tone], since: p.detail });
  }
  for (const d of real) {
    if (d.tone === "warn" || d.tone === "bad") {
      out.push({ id: `d-${d.dev}`, title: `Drive ${d.model || d.dev}`, tone: d.tone, value: DRIVE_WORD[d.tone], since: "", lines: d.problems.map(sentence) });
    }
  }
  return out;
}

export const sentence = (x: string) => x.charAt(0).toUpperCase() + x.slice(1);

/**
 * Largest first, but a row only passes the one above it when it is clearly larger, so nearly equal
 * programs do not swap places on every reading. `before` is the last order's keys.
 */
export function steadyOrder(programs: Program[], by: By, before: string[]): Program[] {
  const place = new Map(before.map((k, i) => [k, i]));
  const at = (p: Program) => place.get(p.key) ?? before.length;
  const rows = [...programs].sort((a, b) => at(a) - at(b) || b[by] - a[by]);
  const clearly = (a: number, b: number) => a - b > (by === "cpu" ? 3 : Math.max(20 * 1024 * 1024, b * 0.05));
  for (let i = 1; i < rows.length; i++) {
    for (let j = i; j > 0 && clearly(rows[j][by], rows[j - 1][by]); j--) [rows[j - 1], rows[j]] = [rows[j], rows[j - 1]];
  }
  return rows;
}

export const stateWord = (state: string) => (state === "active" ? "Running" : state.replace(/_/g, " "));

/** Failed services first, and one sentence for all of them. */
export function serviceSummary(services: Service[]) {
  const failed = services.filter((s) => s.state === "failed");
  const running = services.filter((s) => s.state === "active");
  const other = services.filter((s) => s.state !== "active" && s.state !== "failed");
  return {
    failed: failed.map((s) => s.name),
    list: [...failed, ...other, ...running],
    line:
      running.length !== services.length
        ? `${running.length} of ${services.length} services are running`
        : services.length === 1 ? "The 1 service is running" : `All ${services.length} services are running`,
  };
}

/** The website's Files page for a machine, or "" when it has none. */
export function filesHref(device: Device): string {
  if (isWindowsPc(device)) return device.vpn ? `/app/files/app/${encodeURIComponent(device.vpn.name)}` : "";
  if (!device.managed || device.host_id === "local") return "";
  return `/app/files/sftp/${encodeURIComponent(device.host_id)}`;
}
