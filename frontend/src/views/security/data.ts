// Types, small API hooks and display helpers for the Security check-up.
import { useEffect, useRef, useState } from "preact/hooks";
import { read } from "../../api";
import { errMessage } from "../network/common";

export type Tone = "ok" | "warn" | "bad" | "idle";
export type FindingTone = "bad" | "warn" | "ok" | "unknown";
export type Counts = { bad: number; warn: number; ok: number; unknown: number };
export type Finding = {
  id: string;
  tone: FindingTone;
  title: string;
  detail: string;
  why: string;
  how: string;
  fix?: string;
  /** A fix of OpsDesk's own that is on now and can be turned off. */
  undo?: string;
  ignored?: boolean;
};
export type CrowdSecSummary = {
  version?: string;
  running?: boolean | null;
  blocker?: { name?: string; running?: boolean | null; last_pull?: number; stale?: boolean };
  own_bans?: number | null;
  community?: number | null;
  dropped_packets?: number | null;
  watching?: { source: string; lines_read: number; last_written: number; problem: boolean }[];
};
export type ServerEntry = {
  host_id: string;
  name: string;
  findings: Finding[];
  counts: Counts;
  checked_at: number;
  crowdsec: CrowdSecSummary | null;
  reachable: boolean;
  error: string;
};
export type Overview = {
  servers: ServerEntry[];
  opsdesk: Finding[];
  opsdesk_counts: Counts;
  updated_at: number;
  ai_ready: boolean;
  ai_reason: string;
};
export type Ban = {
  ip: string;
  scope?: string;
  reason: string;
  origin?: string;
  until: number;
  country?: string;
  network?: string;
};
export type Alert = {
  id: number | string;
  ip: string;
  reason: string;
  at: number;
  country?: string;
  network?: string;
  events?: number;
  banned?: boolean;
  targets?: string[];
};
export type CrowdSecFull = CrowdSecSummary & {
  present?: boolean;
  bans?: Ban[];
  alerts?: Alert[];
  totals?: { days?: { day: string; count: number }[]; reasons?: { reason: string; count: number }[] };
  checked_at?: number;
};
export type CrowdSecResult = {
  host_id: string;
  name: string;
  crowdsec: CrowdSecFull | null;
  cached: boolean;
  checked_at: number;
  error: string;
};
export type LookupResult = {
  host_id: string;
  name: string;
  ip: string;
  blocked: boolean | null;
  decisions: Ban[];
  error?: string;
};
export type FixCheckResult = {
  host_id: string;
  name: string;
  what: string;
  allowed: boolean;
  reason: string;
  changes: string[];
  password_only: string[];
  detail: Record<string, unknown>;
};
export type FixResult = {
  host_id: string;
  name: string;
  what: string;
  ok: boolean;
  kept: boolean;
  message: string;
};
export type AiPlanStep = {
  number: number;
  what: string;
  title: string;
  why: string;
  changes: string[];
  risks: string[];
  default_ticked: boolean;
};
export type AiPlanResult = {
  plan_id: string;
  host_id: string;
  name: string;
  ready: boolean;
  reason: string;
  summary: string;
  steps: AiPlanStep[];
  cannot_fix: string[];
  expires_at: number;
};
export type AiApplyResult = {
  plan_id: string;
  host_id: string;
  name: string;
  ok: boolean;
  fixed: string[];
  not_fixed: string[];
  summary: string;
  results: { number: number; what: string; title: string; ok: boolean; message: string }[];
  findings: Finding[];
  job: string;
};
export type BanResult = {
  host_id: string;
  name: string;
  ip: string;
  hours: number;
  reason: string;
  ok: boolean;
  message: string;
};

export function isSelfId(id: string): boolean {
  return id === "opsdesk" || id === "self";
}

export function hostHref(id: string): string {
  return isSelfId(id) ? "/app/settings/security/opsdesk" : `/app/updates/security/${encodeURIComponent(id)}`;
}

export function issueCount(c: Counts): number {
  return (c.bad || 0) + (c.warn || 0);
}

export function stateOf(entry: {
  checked_at: number;
  reachable: boolean;
  counts: Counts;
}): { label: string; tone: Tone } {
  if (!entry.checked_at) return { label: "Not checked yet", tone: "idle" };
  if (!entry.reachable) return { label: "Unreachable", tone: "bad" };
  const n = issueCount(entry.counts);
  if (!n) return { label: "Good", tone: "ok" };
  return { label: `${n} to fix`, tone: entry.counts.bad > 0 ? "bad" : "warn" };
}

export function overviewState(data: Overview): { label: string; tone: Tone } {
  let count = 0;
  let places = 0;
  let bad = false;
  let selfBad = false;
  for (const s of data.servers) {
    const n = issueCount(s.counts);
    if (!n) continue;
    count += n;
    places += 1;
    if (s.counts.bad > 0) bad = true;
  }
  const selfN = issueCount(data.opsdesk_counts);
  if (selfN) {
    count += selfN;
    places += 1;
    selfBad = true;
    if (data.opsdesk_counts.bad > 0) bad = true;
  }
  if (!count) return { label: "Nothing to fix", tone: "ok" };
  const where = places === 1 && selfBad ? "this server" : `${places} server${places === 1 ? "" : "s"}`;
  return {
    label: `${count} thing${count === 1 ? "" : "s"} to fix on ${where}`,
    tone: bad ? "bad" : "warn",
  };
}

export type FlatFinding = { key: string; host_id: string; host_name: string; finding: Finding };

export function toFixRows(data: Overview): FlatFinding[] {
  const rows: FlatFinding[] = [];
  for (const s of data.servers) {
    for (const f of s.findings) {
      if (!f.ignored && (f.tone === "bad" || f.tone === "warn")) {
        rows.push({ key: `${s.host_id}:${f.id}`, host_id: s.host_id, host_name: s.name, finding: f });
      }
    }
  }
  for (const f of data.opsdesk) {
    if (!f.ignored && (f.tone === "bad" || f.tone === "warn")) {
      rows.push({ key: `opsdesk:${f.id}`, host_id: "opsdesk", host_name: "OpsDesk itself", finding: f });
    }
  }
  const rank: Record<string, number> = { bad: 0, warn: 1 };
  rows.sort((a, b) => (rank[a.finding.tone] ?? 2) - (rank[b.finding.tone] ?? 2));
  return rows;
}

export function fmtNum(n: number | null | undefined): string {
  return Number(n ?? 0).toLocaleString("en-US");
}

const PLAIN_REASONS: Record<string, string> = {
  "http-probing": "Trying web paths to find weaknesses",
  "http-sensitive-files": "Looking for secret or backup files on the web server",
  "http-admin-interface-probing": "Looking for admin sign-in pages",
  "http-wordpress-scan": "Looking for weak WordPress parts",
  "http-crawl-non_statics": "Asking for many pages too quickly",
  "http-bad-user-agent": "Web requests from a known scanning tool",
  "http-xss-probing": "Trying script injection on the web server",
  "http-sqli-probing": "Trying database injection on the web server",
  "http-path-traversal-probing": "Trying to read files outside the web site",
  "http-backdoors-attempts": "Looking for back doors on the web server",
  "http-open-proxy": "Trying to use the server as an open proxy",
  "http-dos-invalid-req": "Sending broken web requests",
  "http-generic-bf": "Guessing passwords on a web sign-in",
  "linux-lpe": "Trying a known Linux privilege escalation",
};

/** A CrowdSec rule in plain words, never its code name. A reason someone typed is kept as it is. */
export function plainReason(reason: string): string {
  const raw = String(reason || "").trim();
  if (!raw) return "Blocked by CrowdSec";
  const low = raw.toLowerCase();
  if (low === "manual-block" || low === "blocked from opsdesk" || low.startsWith("manual 'ban'")) return "Blocked by hand";
  // A rule's name is one word, usually after its author; anything with spaces was typed by a person.
  if (/\s/.test(raw)) return raw;
  const rule = low.slice(low.indexOf("/") + 1);
  const cve = /cve[-_](\d{4})[-_](\d+)/.exec(rule);
  if (cve) return `Trying a known flaw (CVE-${cve[1]}-${cve[2]})`;
  if (/^ssh[-_].*bf/.test(rule)) {
    const what = rule.includes("user-enum") ? "user names" : "passwords";
    return `Guessing ${what} over SSH${/slow|time-based/.test(rule) ? ", slowly" : ""}`;
  }
  if (PLAIN_REASONS[rule]) return PLAIN_REASONS[rule];
  if (/^http.*exploit/.test(rule)) return "Trying a known exploit on the web server";
  if (/^http.*wordpress/.test(rule)) return "Attacking WordPress";
  if (/^http.*crawl/.test(rule)) return "Asking for many pages too quickly";
  return low.includes("/") ? `Matched a CrowdSec rule for ${rule.replace(/[_-]+/g, " ")}` : raw;
}

export function untilText(until: number): string {
  if (!until) return "No end time";
  const date = new Date(until * 1000);
  if (date.getTime() <= Date.now()) return "Has ended";
  return `Until ${date.toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" })}`;
}

export function decisionText(decisions: Ban[]): string {
  const d = decisions[0];
  if (!d) return "Blocked by CrowdSec";
  const until = untilText(d.until);
  return `${plainReason(d.reason)}${d.until ? `, ${until.charAt(0).toLowerCase()}${until.slice(1)}` : ""}`;
}

/** Run a callback whenever the page comes back into view. */
export function useVisibleEffect(fn: () => void | Promise<void>) {
  const latest = useRef(fn);
  latest.current = fn;
  useEffect(() => {
    const on = () => {
      if (!document.hidden) void latest.current();
    };
    document.addEventListener("visibilitychange", on);
    return () => document.removeEventListener("visibilitychange", on);
  }, []);
}

export function useOverview() {
  const [data, setData] = useState<Overview | null>(null);
  const [error, setError] = useState("");
  const seq = useRef(0);
  async function reload() {
    const n = ++seq.current;
    try {
      const r = await read<Overview>("security.overview");
      if (n !== seq.current) return;
      setData(r);
      setError("");
    } catch (e) {
      if (n === seq.current) setError(errMessage(e));
    }
  }
  useEffect(() => {
    void reload();
  }, []);
  useVisibleEffect(reload);
  return { data, error, reload };
}
