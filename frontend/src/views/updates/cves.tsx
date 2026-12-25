// Outstanding CVEs: stored free lists (Debian, Ubuntu, CISA KEV, EPSS, MSRC) matched to
// each server's stored packages. Honest words: "open" only means older than the fixed
// version or no fix exists. Nothing is called live; security.cves returns stored results.
import { useEffect, useMemo, useState } from "preact/hooks";
import { lastCves, loadCves } from "../../cves-data";
import { ago } from "../../format";
import type { Device } from "../../types";
import { errMessage } from "../network/common";
import { serverHref } from "./common";
import "./cves.css";

type CvesList = { at: number; failed_at: number; error: string; ok: boolean; source?: string };
export type CvesTotals = { open: number; fixable: number; attacked: number; no_fix: number; restart: number; unimportant: number; undetermined?: number };
type CvesEol = { product: string; release: string; label: string; date: string; past: boolean } | null;
export type CvesServer = {
  host_id: string;
  name: string;
  os: string;
  os_version: string;
  codename: string;
  checked_at: number;
  ok: boolean;
  error: string;
  installed_known: boolean;
  waiting_only: boolean;
  windows_build?: string;
  kind?: string;
  supported?: boolean;
  unsupported_reason?: string;
  not_checked?: boolean;
  not_checked_packages?: number;
  eol?: CvesEol;
  uncovered_kernel?: boolean;
  uncovered_packages?: number;
  not_covered?: string;
  totals: CvesTotals;
};
export type CvesItem = {
  cve: string;
  summary: string;
  package: string;
  installed: string;
  fixed: string;
  severity: string;
  severity_label: string;
  state: string;
  state_label: string;
  note?: string;
  fixable: boolean;
  attacked: boolean;
  attacked_date: string;
  epss: number | null;
  epss_percentile: number | null;
  link: string;
  server_id: string;
  server_name: string;
};
export type CvesResult = {
  schema: number;
  ready: boolean;
  generated_at: number;
  lists_at: number;
  lists: Record<string, CvesList>;
  notes: string[];
  servers: CvesServer[];
  items: CvesItem[];
};

type ServerRef = { id?: string; host_id?: string; name?: string };
type OutstandingProps = {
  servers?: (Device | ServerRef | string)[];
  folded?: boolean;
  data?: CvesResult | null;
};
type HostArg = { host_id?: string; id?: string; name?: string } | string;
type Ref = { id: string; host_id: string; name: string };

function normalise(servers: OutstandingProps["servers"]): Ref[] {
  return (servers ?? []).map((s) => {
    if (typeof s === "string") return { id: s, host_id: s, name: s };
    const host_id = String(s.host_id ?? s.id ?? "");
    return { id: String(s.id ?? host_id), host_id, name: String(s.name ?? host_id) };
  }).filter((s) => !!s.host_id);
}

function fmtClock(ts: number): string {
  if (!ts) return "not yet";
  const d = new Date(ts * 1000);
  const now = new Date();
  const time = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
  const same = d.toDateString() === now.toDateString();
  return same ? `today ${time}` : `${d.toLocaleDateString([], { day: "numeric", month: "short" })} ${time}`;
}

function listLabel(key: string): string {
  if (key === "debian") return "Debian";
  if (key.startsWith("ubuntu:")) return "Ubuntu " + key.slice(7);
  if (key === "cisa") return "attacked-in-the-wild list";
  if (key === "epss") return "EPSS";
  if (key.startsWith("endoflife:")) return "end-of-support (" + key.slice(10) + ")";
  if (key === "windows") return "Windows MSRC";
  return key;
}

function safeLink(url: string, cve: string): string {
  return /^https:\/\//i.test(url || "") ? url : `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`;
}

function epssText(v: number | null): string {
  if (v == null || Number.isNaN(Number(v))) return "";
  return `EPSS ${(Number(v) * 100).toFixed(1)}%`;
}

function sevRank(s: string): number {
  return ({ critical: 5, high: 4, medium: 3, low: 2, unknown: 1 } as Record<string, number>)[s] ?? 1;
}

export function cveFleetNumbers(items: CvesItem[]) {
  const open = new Set<string>();
  const fixable = new Set<string>();
  const attacked = new Set<string>();
  const noFix = new Set<string>();
  for (const r of items) {
    open.add(r.cve);
    if (r.state === "waiting" || r.state === "restart") fixable.add(r.cve);
    if (r.state === "no_fix") noFix.add(r.cve);
    if (r.attacked) attacked.add(r.cve);
  }
  return { open: open.size, fixable: fixable.size, attacked: attacked.size, no_fix: noFix.size };
}

type Group = {
  cve: string;
  item: CvesItem;
  entries: CvesItem[];
  servers: Ref[];
  attacked: boolean;
  fixable: boolean;
  waiting: boolean;
  restart: boolean;
  noFix: boolean;
  attackedNoFix: boolean;
};

function compareItems(a: CvesItem, b: CvesItem): number {
  return (
    Number(b.attacked) - Number(a.attacked)
    || Number(b.state === "waiting" || b.state === "restart") - Number(a.state === "waiting" || a.state === "restart")
    || Number(b.state === "waiting") - Number(a.state === "waiting")
    || sevRank(b.severity) - sevRank(a.severity)
    || (b.epss ?? -1) - (a.epss ?? -1)
    || a.cve.localeCompare(b.cve)
    || a.server_name.localeCompare(b.server_name)
  );
}

function groupItems(items: CvesItem[], refs: Ref[]): Group[] {
  const byHost = new Map(refs.map((r) => [r.host_id, r]));
  const groups = new Map<string, Group>();
  for (const item of [...items].sort(compareItems)) {
    const ref = byHost.get(item.server_id) ?? { id: item.server_id, host_id: item.server_id, name: item.server_name };
    const existing = groups.get(item.cve);
    if (existing) {
      existing.entries.push(item);
      if (!existing.servers.some((s) => s.host_id === ref.host_id)) existing.servers.push(ref);
    } else {
      groups.set(item.cve, {
        cve: item.cve,
        item,
        entries: [item],
        servers: [ref],
        attacked: false,
        fixable: false,
        waiting: false,
        restart: false,
        noFix: false,
        attackedNoFix: false,
      });
    }
  }
  for (const g of groups.values()) {
    g.attacked = g.entries.some((r) => r.attacked);
    g.waiting = g.entries.some((r) => r.state === "waiting");
    g.restart = g.entries.some((r) => r.state === "restart");
    g.fixable = g.waiting || g.restart;
    g.noFix = g.entries.some((r) => r.state === "no_fix");
    g.attackedNoFix = g.entries.some((r) => r.attacked && r.state === "no_fix");
  }
  return [...groups.values()];
}

function uniqueServers(entries: CvesItem[], refs: Ref[]): Ref[] {
  const byHost = new Map(refs.map((r) => [r.host_id, r]));
  const out: Ref[] = [];
  const seen = new Set<string>();
  for (const e of entries) {
    if (seen.has(e.server_id)) continue;
    seen.add(e.server_id);
    out.push(byHost.get(e.server_id) ?? { id: e.server_id, host_id: e.server_id, name: e.server_name });
  }
  return out;
}

function Facts({ items, data, unimportant, undetermined }: { items: CvesItem[]; data: CvesResult; unimportant: number; undetermined: number }) {
  const f = cveFleetNumbers(items);
  return (
    <div class="cve-facts" aria-live="polite">
      <span class="cve-fact-main">
        <strong class={f.fixable && f.attacked ? "cve-fact-bad" : ""}>{f.fixable}</strong>{" "}
        CVE{f.fixable === 1 ? "" : "s"} you can fix
        {f.attacked > 0 && <span class="cve-fact-bad"> · {f.attacked} attacked in the wild</span>}
      </span>
      <small>
        {f.no_fix} without a fix
        {unimportant > 0 ? ` · ${unimportant} unimportant ignored` : ""}
        {undetermined > 0 ? ` · ${undetermined} undetermined` : ""}
        {` · lists from ${fmtClock(data.lists_at)}`}
      </small>
    </div>
  );
}

const ADD_SELF = "add it as a server.";

function listWarnings(data: CvesResult): string[] {
  const lines: string[] = [];
  if (!data.lists_at) lines.push("The CVE lists have not been read yet.");
  for (const [key, meta] of Object.entries(data.lists || {})) {
    if (meta.source === "usn") {
      lines.push(`${listLabel(key)}: only CVEs with a fix are known (the CVE list could not be read; the USN list is used).`);
    }
    if (!meta.at) {
      lines.push(`${listLabel(key)} list has not been read yet${meta.error ? `: ${meta.error}` : ""}.`);
    } else if (meta.error) {
      lines.push(`${listLabel(key)} list could not be refreshed (${meta.error}); last good copy is from ${fmtClock(meta.at)} (${ago(meta.at)}).`);
    }
  }
  return lines;
}

function Warnings({ servers, refs, data }: { servers: CvesServer[]; refs: Ref[]; data: CvesResult }) {
  const lines: string[] = [];
  const partial = new Set<string>();
  const unchecked = new Set<string>();
  for (const [key, meta] of Object.entries(data.lists || {})) {
    if (meta.source !== "usn" || !key.startsWith("ubuntu:")) continue;
    const code = key.slice(7);
    for (const s of servers) {
      if (s.os === "ubuntu" && s.codename === code) partial.add(s.host_id);
    }
  }
  lines.push(...listWarnings(data));
  const present = new Set(servers.map((s) => s.host_id));
  for (const ref of refs) {
    if (data.ready && !present.has(ref.host_id) && !data.servers.some((s) => s.host_id === ref.host_id)) {
      lines.push(`${ref.name} is not in the stored CVE result yet.`);
    }
  }
  for (const s of servers) {
    if (!s.ok) lines.push(`${s.name} could not be read${s.error ? `: ${s.error}` : ""}.`);
    if (s.ok && s.supported === false && s.kind === "local") {
      unchecked.add(s.host_id);
      lines.push(`${s.name}: not checked. OpsDesk runs in a container there; to check it, ${ADD_SELF}`);
    } else if (s.ok && s.error) {
      unchecked.add(s.host_id);
      lines.push(`${s.name}: ${s.error.replace(/\.$/, "")}.`);
    }
    if (s.waiting_only) {
      partial.add(s.host_id);
      lines.push(`${s.name}: only waiting packages are matched because the server's installed package list is not known (older agent).`);
    }
    if ((s.not_checked_packages ?? 0) > 0) {
      partial.add(s.host_id);
      const n = s.not_checked_packages ?? 0;
      lines.push(`${s.name}: ${n} package${n === 1 ? "" : "s"} not checked yet.`);
    }
    const kernel = s.uncovered_kernel || (s.not_covered || "").includes("not covered by Debian");
    const other = s.uncovered_packages ?? 0;
    if (kernel || other > 0) {
      partial.add(s.host_id);
      const what = [kernel && "its kernel", other > 0 && `${other} package${other === 1 ? "" : "s"} from other sources`].filter(Boolean).join(" and ");
      lines.push(`${s.name}: checked, except ${what}. The system's own CVE list does not cover ${other > 1 || (kernel && other > 0) ? "them" : "it"}.`);
    }
    if (s.eol?.past) lines.push(`${s.name}: ${s.eol.label || s.eol.release} is past end of support (${s.eol.date}).`);
  }
  if (!lines.length) return null;
  const parts = [unchecked.size && `${unchecked.size} not checked`, partial.size && `${partial.size} partly checked`].filter(Boolean);
  const summary = parts.length ? `Servers and PCs: ${parts.join(", ")}` : "Some CVE lists need attention";
  return (
    <details class="cve-warn">
      <summary>{summary}</summary>
      <ul>
        {lines.map((line, i) => <li key={i}>{line.endsWith(ADD_SELF) ? <>{line.slice(0, -ADD_SELF.length)}<a href="/app/add?self">{ADD_SELF.slice(0, -1)}</a>.</> : line}</li>)}
      </ul>
    </details>
  );
}

function CveTable({ groups, refs }: { groups: Group[]; refs: Ref[] }) {
  return (
    <div class="cve-tablewrap">
      <table class="cve-table">
        <caption class="sr-only">Outstanding CVEs matched to servers</caption>
        <thead>
          <tr>
            <th scope="col">CVE</th>
            <th scope="col">What it is</th>
            <th scope="col">Package and versions</th>
            <th scope="col">Servers</th>
            <th scope="col">Severity</th>
            <th scope="col">Attacked</th>
            <th scope="col">What fixes it</th>
          </tr>
        </thead>
        <tbody>
          {groups.map((g) => {
            const item = g.item;
            const states = new Map<string, { state: string; label: string; note: string }>();
            for (const e of g.entries) {
              const key = `${e.state}|${e.state_label}|${e.note || ""}`;
              if (!states.has(key)) states.set(key, { state: e.state, label: e.state_label, note: e.note || "" });
            }
            const installs = uniqueServers(g.entries.filter((e) => e.state === "waiting"), refs);
            const restarts = uniqueServers(g.entries.filter((e) => e.state === "restart"), refs);
            const summary = g.entries.find((e) => e.summary)?.summary || "";
            return (
              <tr key={g.cve}>
                <td data-label="CVE" class="cve-cve">
                  <a href={safeLink(item.link, item.cve)} target="_blank" rel="noopener noreferrer">{item.cve}</a>
                </td>
                <td data-label="What it is" class="cve-what">
                  <span class="cve-sum" title={summary || undefined}>{summary || "No summary"}</span>
                </td>
                <td data-label="Package and versions" class="cve-pkg">
                  {g.servers.map((s) => {
                    const entries = g.entries.filter((e) => e.server_id === s.host_id);
                    return (
                      <div class="cve-pkg-srv" key={s.host_id}>
                        <span class="cve-pkg-server">{s.name}</span>
                        {entries.map((e, i) => (
                          <span class="cve-pkg-line" key={`${e.package}-${e.installed}-${e.fixed}-${e.state}-${i}`}>
                            <strong class="mono">{e.package}</strong>{" "}
                            <span class="mono cve-vers">
                              {e.installed || "unknown"}{e.fixed ? ` → ${e.fixed}` : ""}
                            </span>
                            {e.state === "no_fix" && <small class="cve-no-fix-tag">{e.state_label}</small>}
                          </span>
                        ))}
                      </div>
                    );
                  })}
                </td>
                <td data-label="Servers" class="cve-servers">
                  {g.servers.map((s) => <span key={s.host_id} class="cve-server-name">{s.name}</span>)}
                </td>
                <td data-label="Severity" class="cve-sev-cell">
                  <span class={`cve-sev sev-${item.severity}`}>{item.severity_label || "Unknown"}</span>
                  {item.epss != null && <small class="cve-epss">{epssText(item.epss)}</small>}
                </td>
                <td data-label="Attacked" class="cve-attack-cell">
                  {g.attacked ? (
                    <span class="cve-attacked" title={item.attacked_date ? `CISA known exploited since ${item.attacked_date}` : "In the CISA known exploited list"}>Yes</span>
                  ) : (
                    <span class="s">No</span>
                  )}
                </td>
                <td data-label="What fixes it" class="cve-fix-cell">
                  {[...states.values()].map((st, i) => (
                    <span key={i} class={`cve-state cve-state-${st.state}`}>
                      {st.label}
                      {st.note && <small class="cve-note">{st.note}</small>}
                    </span>
                  ))}
                  {(installs.length > 0 || restarts.length > 0) && (
                    <div class="cve-fix-actions">
                      {installs.length > 0 && (
                        <span class="cve-installs">
                          {installs.map((s) => (
                            <a
                              key={s.host_id}
                              class="bt cve-install"
                              href={serverHref(s.id || s.host_id)}
                              title={`Install on ${s.name}`}
                              aria-label={`Install on ${s.name}`}
                            >
                              Install {s.name} →
                            </a>
                          ))}
                        </span>
                      )}
                      {restarts.length > 0 && (
                        <span class="cve-installs">
                          {restarts.map((s) => (
                            <a
                              key={s.host_id}
                              class="bt cve-install"
                              href={serverHref(s.id || s.host_id)}
                              title={`Restart on ${s.name}`}
                              aria-label={`Restart on ${s.name}`}
                            >
                              Restart {s.name} →
                            </a>
                          ))}
                        </span>
                      )}
                    </div>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function Outstanding({ servers, folded = false, data: outerData }: OutstandingProps) {
  const external = outerData !== undefined;
  const [data, setData] = useState<CvesResult | null>(outerData ?? lastCves());
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(!(outerData ?? lastCves()));
  const [reloadToken, setReloadToken] = useState(0);
  const [foldOpen, setFoldOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [stateFilter, setStateFilter] = useState("fixable");
  const [attackedOnly, setAttackedOnly] = useState(false);
  const [serverFilter, setServerFilter] = useState("all");
  const [showAll, setShowAll] = useState(false);

  const refs = useMemo(() => normalise(servers), [servers]);
  const hostKey = useMemo(() => refs.map((r) => r.host_id).join(","), [refs]);

  useEffect(() => {
    if (external) {
      setData(outerData ?? null);
      setLoading(false);
      return;
    }
    let stop = false;
    setLoading(true);
    setError("");
    loadCves(reloadToken > 0)
      .then((r) => {
        if (stop) return;
        setData(r);
        setLoading(false);
      })
      .catch((e) => {
        if (stop) return;
        setError(errMessage(e));
        setLoading(false);
      });
    return () => { stop = true; };
  }, [reloadToken, hostKey, external, outerData]);

  const scopedHosts = useMemo(() => (refs.length ? refs : null), [refs]);
  const inScope = (hostId: string) => {
    if (serverFilter !== "all") return hostId === serverFilter;
    if (!scopedHosts) return true;
    return scopedHosts.some((r) => r.host_id === hostId);
  };
  const serverList = useMemo(() => {
    if (!data) return [];
    if (!scopedHosts) return data.servers;
    const wanted = new Set(scopedHosts.map((r) => r.host_id));
    return data.servers.filter((s) => wanted.has(s.host_id));
  }, [data, scopedHosts]);
  const scopedItems = useMemo(() => {
    if (!data) return [];
    if (!scopedHosts) return data.items;
    const wanted = new Set(scopedHosts.map((r) => r.host_id));
    return data.items.filter((r) => wanted.has(r.server_id));
  }, [data, scopedHosts]);
  const serverFilteredItems = useMemo(
    () => scopedItems.filter((r) => inScope(r.server_id)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [scopedItems, serverFilter],
  );
  const serverFilteredServers = useMemo(
    () => serverList.filter((s) => serverFilter === "all" || s.host_id === serverFilter),
    [serverList, serverFilter],
  );
  const unimportant = useMemo(
    () => serverFilteredServers.reduce((n, s) => n + (s.totals?.unimportant ?? 0), 0),
    [serverFilteredServers],
  );
  const undetermined = useMemo(
    () => serverFilteredServers.reduce((n, s) => n + (s.totals?.undetermined ?? 0), 0),
    [serverFilteredServers],
  );
  const baseGroups = useMemo(() => groupItems(serverFilteredItems, refs), [serverFilteredItems, refs]);
  const counts = useMemo(() => ({
    fixable: baseGroups.filter((g) => g.fixable).length,
    noFix: baseGroups.filter((g) => g.noFix).length,
    all: baseGroups.length,
  }), [baseGroups]);
  const groups = useMemo(() => {
    const q = query.trim().toLowerCase();
    return baseGroups.filter((g) => {
      if (attackedOnly && !g.attacked) return false;
      const passState = stateFilter === "all"
        ? true
        : stateFilter === "fixable"
          ? g.fixable
          : stateFilter === "no_fix"
            ? g.noFix
            : true;
      if (!passState && !g.attackedNoFix) return false;
      if (!q) return true;
      return g.entries.some((r) =>
        [r.cve, r.summary, r.package, r.installed, r.fixed, r.severity_label, r.state_label, r.server_name]
          .some((v) => String(v || "").toLowerCase().includes(q)),
      ) || g.servers.some((s) => s.name.toLowerCase().includes(q));
    });
  }, [baseGroups, query, stateFilter, attackedOnly]);
  const shown = showAll ? groups : groups.slice(0, 15);
  const resetPage = () => setShowAll(false);

  useEffect(() => { resetPage(); }, [query, stateFilter, attackedOnly, serverFilter, hostKey]);
  useEffect(() => {
    const onFilter = (event: Event) => {
      const detail = (event as CustomEvent<{ hostId: string; state: string }>).detail;
      if (!detail?.hostId) return;
      setServerFilter(detail.hostId);
      setStateFilter(detail.state === "no_fix" ? "no_fix" : "fixable");
      setFoldOpen(true);
      setTimeout(() => document.getElementById("uo-cves")?.scrollIntoView({ block: "start" }), 0);
    };
    window.addEventListener("updates:cve-filter", onFilter);
    return () => window.removeEventListener("updates:cve-filter", onFilter);
  }, []);

  const reload = () => setReloadToken((n) => n + 1);
  const head = (
    <>
      <h2>Outstanding CVEs</h2>
      <span class="s">From the stored free lists; no server is called for this view.</span>
    </>
  );
  const body = (
      <div class="cve-body">
        {error && <p class="error" role="alert">{error} <button type="button" class="btn-link" onClick={reload}>Try again</button></p>}
        {loading && !data && <p class="s" role="status">Reading the stored CVE lists…</p>}
        {data && (
          <>
            {!data.ready ? (
              <div class="cve-warn" role="status">
                <p>CVE lists have not been checked yet. The daily job fills this in; nothing is shown as fine.</p>
              </div>
            ) : (
              <>
                <Facts items={serverFilteredItems} data={data} unimportant={unimportant} undetermined={undetermined} />
                <Warnings servers={serverFilteredServers} refs={scopedHosts ?? refs} data={data} />
                <div class="cve-tools">
                  <label class="cve-search">
                    <span class="sr-only">Search CVEs, packages or servers</span>
                    <input
                      type="search"
                      placeholder="Search CVE, package, server…"
                      value={query}
                      onInput={(e) => setQuery(e.currentTarget.value)}
                    />
                  </label>
                  {serverList.length > 1 && (
                    <label class="cve-filter">
                      <span>Server</span>
                      <select value={serverFilter} onChange={(e) => setServerFilter(e.currentTarget.value)}>
                        <option value="all">All servers</option>
                        {serverList.map((s) => <option key={s.host_id} value={s.host_id}>{s.name}</option>)}
                      </select>
                    </label>
                  )}
                  <label class="cve-filter">
                    <span>State</span>
                    <select value={stateFilter} onChange={(e) => setStateFilter(e.currentTarget.value)}>
                      <option value="fixable">You can fix ({counts.fixable})</option>
                      <option value="no_fix">Without a fix ({counts.noFix})</option>
                      <option value="all">All open ({counts.all})</option>
                    </select>
                  </label>
                  <label class="check cve-check">
                    <input type="checkbox" checked={attackedOnly} onChange={(e) => setAttackedOnly(e.currentTarget.checked)} />
                    <span>Attacked in the wild</span>
                  </label>
                </div>
                {shown.length === 0 ? (
                  <p class="s cve-empty">
                    {groups.length === 0
                      ? (baseGroups.length === 0
                        ? "No open CVEs in the stored lists for these servers."
                        : stateFilter === "fixable" && counts.fixable === 0
                          ? "No CVEs you can fix in the stored lists for these servers."
                          : "No CVEs match these filters.")
                      : ""}
                  </p>
                ) : (
                  <CveTable groups={shown} refs={refs} />
                )}
                {groups.length > 15 && (
                  <div class="cve-more">
                    <button type="button" class="bt" onClick={() => setShowAll((v) => !v)}>
                      {showAll ? "Show first 15" : `Show all ${groups.length}`}
                    </button>
                  </div>
                )}
                {data.notes?.length > 0 && (
                  <ul class="cve-notes">
                    {data.notes.map((n, i) => <li key={i}>{n}</li>)}
                  </ul>
                )}
              </>
            )}
          </>
        )}
      </div>
  );
  if (folded) {
    return (
      <details
        class="pn cve-panel uo-fold"
        id="uo-cves"
        open={foldOpen}
        onToggle={(e) => setFoldOpen((e.currentTarget as HTMLDetailsElement).open)}
      >
        <summary class="pn-h">
          <h2>Outstanding CVEs</h2>
          <span class="uo-fold-hint">{foldOpen ? "Hide" : "Show"}</span>
        </summary>
        {foldOpen && body}
      </details>
    );
  }
  return (
    <section class="pn cve-panel" id="uo-cves" aria-label="Outstanding CVEs">
      <div class="pn-h">{head}</div>
      {body}
    </section>
  );
}

export function serverCveNumbers(data: CvesResult, hostId: string) {
  const rows = data.items.filter((r) => r.server_id === hostId);
  const fixable = new Set(rows.filter((r) => r.state === "waiting" || r.state === "restart").map((r) => r.cve));
  const noFix = new Set(rows.filter((r) => r.state === "no_fix").map((r) => r.cve));
  const attacked = new Set(rows.filter((r) => r.attacked).map((r) => r.cve));
  const attackedFixable = new Set(rows.filter((r) => r.attacked && (r.state === "waiting" || r.state === "restart")).map((r) => r.cve));
  const open = new Set(rows.map((r) => r.cve));
  return { open: open.size, fixable: fixable.size, noFix: noFix.size, attacked: attacked.size, attackedFixable: attackedFixable.size };
}

export function CveCount({ host, data: outerData }: { host: HostArg; data?: CvesResult | null }) {
  const hostId = typeof host === "string" ? host : String(host.host_id ?? host.id ?? "");
  const [data, setData] = useState<CvesResult | null>(outerData ?? lastCves());
  useEffect(() => {
    if (outerData !== undefined) {
      setData(outerData);
      return;
    }
    let stop = false;
    loadCves().then((r) => { if (!stop) setData(r); }, () => { if (!stop) setData(null); });
    return () => { stop = true; };
  }, [hostId, outerData]);
  if (!data || !hostId) {
    return <span class="cve-count cve-count-unknown" title="CVE lists not read yet">CVEs?</span>;
  }
  if (!data.ready) return <span class="cve-count cve-count-unknown" title="CVE lists not read yet">CVEs?</span>;
  const s = data.servers.find((x) => x.host_id === hostId || x.name === hostId);
  if (!s || !s.ok) {
    return <span class="cve-count cve-count-unknown" title={s?.error || "Could not be read"}>CVEs unknown</span>;
  }
  if (s.error || s.not_checked || s.supported === false) {
    return (
      <span class="cve-count cve-count-unknown" title={s.error || "CVEs not checked yet"}>
        CVEs not checked yet
      </span>
    );
  }
  const missing = s.not_checked_packages ?? 0;
  const missingNote = missing > 0 ? `, ${missing} package${missing === 1 ? "" : "s"} not checked yet` : "";
  const { fixable, noFix, attacked, attackedFixable } = serverCveNumbers(data, hostId);
  if (!fixable && !noFix) {
    if (missing > 0) {
      return (
        <span class="cve-count cve-count-unknown" title={`${missing} package${missing === 1 ? "" : "s"} not checked yet`}>
          CVEs not checked yet
        </span>
      );
    }
    return <span class="cve-count cve-count-ok" title="No open CVEs in the stored lists">No open CVEs</span>;
  }
  if (!fixable) {
    return (
      <span
        class="cve-count cve-count-unknown"
        title={`0 you can fix, ${noFix} without a fix${attacked ? `, ${attacked} attacked in the wild` : ""}${missingNote}`}
      >
        {noFix} without a fix
        {attacked > 0 ? ` - ${attacked} attacked` : ""}
      </span>
    );
  }
  return (
    <span
      class={`cve-count${attackedFixable ? " cve-count-bad" : ""}`}
      title={`${fixable} you can fix, ${noFix} without a fix${attacked ? `, ${attacked} attacked in the wild` : ""}${missingNote}`}
    >
      {fixable} you can fix
      {noFix > 0 ? ` · ${noFix} without` : ""}
      {attackedFixable > 0 ? ` · ${attackedFixable} attacked` : ""}
    </span>
  );
}
