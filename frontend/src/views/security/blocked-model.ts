// Many machines' CrowdSec answers in, rows out: one per address. Pure, for both interfaces.
import { decisionText, plainReason, type CrowdSecResult, type LookupResult } from "./data";

export type Machine = { host_id: string; name: string };
/** One machine's answer. Neither field: still being read. */
export type Answer = { res?: CrowdSecResult; error?: string };
export type Row = {
  ip: string;
  from: string;
  words: string;
  rule: string;
  machines: Machine[];
  tries: number;
  /** When it was last seen. */
  at: number;
  /** When the block ends; 0 is never. */
  until: number;
};
export type MachineRow = Machine & {
  waiting: boolean;
  /** Why it did not answer. */
  error: string;
  blocking: boolean | null;
  own: number | null;
  community: number | null;
  dropped: number | null;
  watched: number;
  problems: number;
};

type Seen = { ip: string; from: string; rule: string; machine: Machine; tries?: number; at?: number; until?: number };
type Found = Map<string, Row & { rank: number }>;

/** Put one sighting into its address's row. The words are those of the highest rank: the newest. */
function add(rows: Found, s: Seen, rank: number) {
  const key = s.ip.toLowerCase();
  let row = rows.get(key);
  if (!row) {
    row = { ip: s.ip, from: "", words: "", rule: "", machines: [], tries: 0, at: 0, until: s.until ?? 0, rank: -1 };
    rows.set(key, row);
  } else if (s.until !== undefined) {
    row.until = row.until && s.until ? Math.max(row.until, s.until) : 0;
  }
  if (rank > row.rank) Object.assign(row, { rank, rule: s.rule, words: plainReason(s.rule) });
  row.from ||= s.from;
  row.tries += s.tries ?? 0;
  row.at = Math.max(row.at, s.at ?? 0);
  if (!row.machines.some((m) => m.host_id === s.machine.host_id)) row.machines.push(s.machine);
}

const from = (x: { country?: string; network?: string }) => [x.country, x.network].filter(Boolean).join(" · ");

export function buildBlocked(machines: Machine[], answers: Record<string, Answer>, now: number) {
  const blocked: Found = new Map();
  const trying: Found = new Map();
  const rest: Found = new Map();
  const origins = new Map<string, string>(); // a hand-made block has no country; an alert may
  const alerts: (Seen & { key: string })[] = [];
  const rows: MachineRow[] = machines.map((machine) => {
    const answer = answers[machine.host_id];
    const cs = answer?.error || answer?.res?.error ? null : answer?.res?.crowdsec;
    const line: MachineRow = {
      ...machine, waiting: !answer, error: "", blocking: null, own: null, community: null, dropped: null, watched: 0, problems: 0,
    };
    if (!cs) {
      if (answer) line.error = answer.error || answer.res?.error || "CrowdSec did not answer.";
      return line;
    }
    const here = new Set<string>();
    for (const b of cs.bans ?? []) {
      here.add(b.ip.toLowerCase());
      add(blocked, { ip: b.ip, from: from(b), rule: b.reason, machine, until: b.until }, b.until || Infinity);
    }
    for (const a of cs.alerts ?? []) {
      const at = a.at;
      if (!a.ip || !at || now - at > 7 * 86400 || at > now + 120) continue;
      const key = a.ip.toLowerCase();
      if (from(a)) origins.set(key, from(a));
      const seen = { key, ip: a.ip, from: from(a), rule: a.reason, machine, tries: a.events || 1, at };
      alerts.push(seen);
      // An alert that came with a block of its own is not "only reported", even once that block is over.
      if (!a.banned && now - at <= 86400 && !here.has(key)) add(trying, seen, at);
    }
    const blocker = cs.blocker;
    return {
      ...line,
      blocking: blocker?.running == null ? (blocker?.stale ? false : null) : blocker.running && !blocker.stale,
      own: cs.own_bans ?? cs.bans?.length ?? null,
      community: cs.community ?? null,
      dropped: cs.dropped_packets ?? null,
      watched: cs.watching?.length ?? 0,
      problems: cs.watching?.filter((w) => w.problem).length ?? 0,
    };
  });
  for (const a of alerts) if (!blocked.has(a.key) && !trying.has(a.key)) add(rest, a, a.at ?? 0);
  const list = (found: Found, by: (r: Row) => number): Row[] =>
    [...found.values()].map((r) => ({ ...r, from: r.from || origins.get(r.ip.toLowerCase()) || "" })).sort((a, b) => by(b) - by(a));
  return {
    trying: list(trying, (r) => r.at),
    blocked: list(blocked, (r) => r.until || Number.MAX_SAFE_INTEGER),
    earlier: list(rest, (r) => r.at),
    machines: rows,
  };
}
export type Model = ReturnType<typeof buildBlocked>;

export function names(list: { name: string }[]): string {
  const all = list.map((m) => m.name);
  return all.length > 1 ? `${all.slice(0, -1).join(", ")} and ${all[all.length - 1]}` : (all[0] ?? "");
}

/** The page in one sentence. A machine without an answer is named, never counted as nothing. */
export function headline(model: Model): string {
  const answered = model.machines.filter((m) => !m.waiting && !m.error);
  const silent = model.machines.filter((m) => m.error);
  const waiting = model.machines.filter((m) => m.waiting);
  const say: string[] = [];
  if (answered.length) {
    const n = model.blocked.length;
    const t = model.trying.length;
    say.push(`${n || "No"} address${n === 1 ? "" : "es"} blocked on ${names(answered)}.`);
    if (t) say.push(`${t} ${t === 1 ? "is" : "are"} still trying and not blocked.`);
  }
  if (silent.length) say.push(`${names(silent)} did not answer.`);
  if (waiting.length) say.push(`Still reading ${names(waiting)}…`);
  return say.join(" ");
}

export function matches(row: Row, query: string): boolean {
  const q = query.trim().toLowerCase();
  return !q || `${row.ip} ${row.from} ${row.words} ${row.machines.map((m) => m.name).join(" ")}`.toLowerCase().includes(q);
}

/** A whole IPv4 or IPv6 address, not the start of one. The server checks it properly. */
export function isAddress(query: string): boolean {
  const q = query.trim();
  if (/^((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)$/.test(q)) return true;
  if (!/^[0-9a-f:]+$/i.test(q)) return false;
  const groups = q.split(":");
  if (groups.some((g) => g.length > 4)) return false;
  return q.includes("::") ? groups.length >= 3 && !q.endsWith(":::") : groups.length === 8 && groups.every(Boolean);
}

/** What every machine said about one address, in one line. */
export function lookupLine(found: LookupResult[]): string {
  return found
    .map((r) => {
      if (r.error || r.blocked == null) return `${r.name}: could not tell${r.error ? ` (${r.error})` : ""}`;
      return `${r.name}: ${r.blocked ? `blocked (${decisionText(r.decisions)})` : "not blocked"}`;
    })
    .join(" · ");
}
