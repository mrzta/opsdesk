// Outstanding CVEs for one server, from the stored lists: no server is called for this view.
import { useMemo, useState } from "preact/hooks";
import { loadCves } from "../../../src/cves-data";
import { ago } from "../../../src/format";
import { openPage } from "../../nav";
import { ErrorLine, Loading, rowKeys, useLoader, useMenu } from "./ui";

type CvesList = { at: number; failed_at: number; error: string; ok: boolean; source?: string };
type CvesTotals = { open: number; fixable: number; attacked: number; no_fix: number; restart: number; unimportant: number; undetermined?: number };
type CvesServer = {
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
  supported?: boolean;
  kind?: string;
  not_checked?: boolean;
  not_checked_packages?: number;
  eol?: { product: string; release: string; label: string; date: string; past: boolean } | null;
  uncovered_kernel?: boolean;
  uncovered_packages?: number;
  not_covered?: string;
  totals: CvesTotals;
};
type CvesItem = {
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
  link: string;
  server_id: string;
  server_name: string;
};
type CvesResult = {
  schema: number;
  ready: boolean;
  generated_at: number;
  lists_at: number;
  lists: Record<string, CvesList>;
  notes: string[];
  servers: CvesServer[];
  items: CvesItem[];
};
type Ref = { id: string; host_id: string; name: string };
type Group = { cve: string; item: CvesItem; entries: CvesItem[]; attacked: boolean; fixable: boolean; noFix: boolean };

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

function sevRank(s: string): number {
  return ({ critical: 5, high: 4, medium: 3, low: 2, unknown: 1 } as Record<string, number>)[s] ?? 1;
}

function compareItems(a: CvesItem, b: CvesItem): number {
  return (
    Number(b.attacked) - Number(a.attacked) ||
    Number(b.state === "waiting" || b.state === "restart") - Number(a.state === "waiting" || a.state === "restart") ||
    sevRank(b.severity) - sevRank(a.severity) ||
    (b.epss ?? -1) - (a.epss ?? -1) ||
    a.cve.localeCompare(b.cve) ||
    a.package.localeCompare(b.package)
  );
}

function groupItems(items: CvesItem[]): Group[] {
  const groups = new Map<string, Group>();
  for (const item of [...items].sort(compareItems)) {
    const existing = groups.get(item.cve);
    if (existing) {
      existing.entries.push(item);
      existing.attacked = existing.attacked || item.attacked;
      existing.fixable = existing.fixable || item.state === "waiting" || item.state === "restart";
      existing.noFix = existing.noFix || item.state === "no_fix";
    } else {
      groups.set(item.cve, {
        cve: item.cve,
        item,
        entries: [item],
        attacked: item.attacked,
        fixable: item.state === "waiting" || item.state === "restart",
        noFix: item.state === "no_fix",
      });
    }
  }
  return [...groups.values()];
}

function listWarnings(data: CvesResult, server: CvesServer | undefined, ref: Ref): string[] {
  const lines: string[] = [];
  if (!data.lists_at) lines.push("The CVE lists have not been read yet.");
  for (const [key, meta] of Object.entries(data.lists || {})) {
    if (meta.source === "usn") {
      lines.push(`${listLabel(key)}: only CVEs with a fix are known (the CVE list could not be read; the USN list is used).`);
    }
    if (!meta.at) lines.push(`${listLabel(key)} list has not been read yet${meta.error ? `: ${meta.error}` : ""}.`);
    else if (meta.error) {
      lines.push(`${listLabel(key)} list could not be refreshed (${meta.error}); last good copy is from ${ago(meta.at)}.`);
    }
  }
  if (data.ready && !data.servers.some((s) => s.host_id === ref.host_id)) {
    lines.push(`${ref.name} is not in the stored CVE result yet.`);
  }
  if (server) {
    if (!server.ok) lines.push(`${server.name} could not be read${server.error ? `: ${server.error}` : ""}.`);
    if (server.ok && server.supported === false && server.kind === "local") {
      lines.push(`${server.name}: not checked. OpsDesk runs in a container there; add it as a server.`);
    } else if (server.ok && server.error) {
      lines.push(`${server.name}: ${server.error.replace(/\.$/, "")}.`);
    }
    if (server.waiting_only) lines.push(`${server.name}: only waiting packages are matched (older agent).`);
    const missing = server.not_checked_packages ?? 0;
    if (missing > 0) lines.push(`${server.name}: ${missing} package${missing === 1 ? "" : "s"} not checked yet.`);
    if (server.uncovered_kernel || (server.not_covered || "").includes("not covered by Debian")) {
      lines.push(`${server.name}: its kernel is not covered by the system's own CVE list.`);
    }
    const other = server.uncovered_packages ?? 0;
    if (other > 0) lines.push(`${server.name}: ${other} package${other === 1 ? "" : "s"} from other sources are not covered.`);
    if (server.eol?.past) lines.push(`${server.name}: ${server.eol.label || server.eol.release} is past end of support (${server.eol.date}).`);
  }
  return lines;
}

const links = (r: Ref) => ({ Install: `/updates?server=${encodeURIComponent(r.id)}`, Restart: `/updates?server=${encodeURIComponent(r.id)}` });

export function CvesPanel({ server }: { server: Ref }) {
  const { data, error, reload } = useLoader<CvesResult>(() => loadCves(true), [server.host_id]);
  const [query, setQuery] = useState("");
  const [stateFilter, setStateFilter] = useState("fixable");
  const [attackedOnly, setAttackedOnly] = useState(false);
  const [showAll, setShowAll] = useState(false);
  const menu = useMenu();

  const scoped = useMemo(() => (data?.items ?? []).filter((r) => r.server_id === server.host_id), [data, server.host_id]);
  const baseGroups = useMemo(() => groupItems(scoped), [scoped]);
  const counts = useMemo(
    () => ({
      fixable: baseGroups.filter((g) => g.fixable).length,
      noFix: baseGroups.filter((g) => g.noFix).length,
      all: baseGroups.length,
    }),
    [baseGroups],
  );
  const groups = useMemo(() => {
    const q = query.trim().toLowerCase();
    return baseGroups.filter((g) => {
      if (attackedOnly && !g.attacked) return false;
      if (stateFilter === "fixable" && !g.fixable) return false;
      if (stateFilter === "no_fix" && !g.noFix) return false;
      if (!q) return true;
      return g.entries.some((r) =>
        [r.cve, r.summary, r.package, r.installed, r.fixed, r.severity_label, r.state_label].some((v) =>
          String(v || "").toLowerCase().includes(q),
        ),
      );
    });
  }, [baseGroups, query, stateFilter, attackedOnly]);
  const shown = showAll ? groups : groups.slice(0, 15);
  const serverInfo = data?.servers.find((s) => s.host_id === server.host_id);

  return (
    <section class="se-pane" aria-labelledby="se-cves">
      <div class="se-panehead">
        <h2 id="se-cves">Outstanding CVEs</h2>
        <span class="se-note">From the stored free lists; no server is called for this view.</span>
      </div>
      {error && <ErrorLine text={error} retry={() => void reload()} />}
      {!data && !error && <Loading />}
      {data && !data.ready && (
        <p class="se-warn" role="status">
          CVE lists have not been checked yet. The daily job fills this in; nothing is shown as fine.
        </p>
      )}
      {data && data.ready && (
        <>
          <p class="se-note">
            <strong>{counts.fixable}</strong> CVE{counts.fixable === 1 ? "" : "s"} you can fix
            {baseGroups.some((g) => g.attacked) && (
              <span class="se-bad"> · {baseGroups.filter((g) => g.attacked).length} attacked in the wild</span>
            )}
            {` · ${counts.noFix} without a fix · lists from ${data.lists_at ? ago(data.lists_at) : "not yet"}`}
          </p>
          {(() => {
            const lines = listWarnings(data, serverInfo, server);
            return lines.length ? (
              <details class="se-details">
                <summary>Some CVE lists need attention</summary>
                <ul class="se-plainlist">
                  {lines.map((line, i) => (
                    <li key={i}>{line}</li>
                  ))}
                </ul>
              </details>
            ) : null;
          })()}
          <div class="se-tools">
            <label class="dk-field se-search">
              <span>Search CVEs, packages or servers</span>
              <input
                class="se-input"
                type="search"
                placeholder="Search CVE, package…"
                value={query}
                onInput={(e) => {
                  setQuery(e.currentTarget.value);
                  setShowAll(false);
                }}
              />
            </label>
            <label class="dk-field">
              <span>State</span>
              <select
                class="se-select"
                value={stateFilter}
                onChange={(e) => {
                  setStateFilter(e.currentTarget.value);
                  setShowAll(false);
                }}
              >
                <option value="fixable">You can fix ({counts.fixable})</option>
                <option value="no_fix">Without a fix ({counts.noFix})</option>
                <option value="all">All open ({counts.all})</option>
              </select>
            </label>
            <label class="se-check se-toolcheck">
              <input
                type="checkbox"
                checked={attackedOnly}
                onChange={(e) => {
                  setAttackedOnly(e.currentTarget.checked);
                  setShowAll(false);
                }}
              />
              <span>Attacked in the wild</span>
            </label>
          </div>
          {shown.length === 0 ? (
            <p class="se-empty">
              {groups.length === 0
                ? baseGroups.length === 0
                  ? "No open CVEs in the stored lists for this server."
                  : "No CVEs match these filters."
                : ""}
            </p>
          ) : (
            <div class="se-rows" data-se-rows role="list" aria-label="Outstanding CVEs">
              {shown.map((g) => {
                const item = g.item;
                const ref = server;
                const waiting = g.entries.filter((e) => e.state === "waiting");
                const restarts = g.entries.filter((e) => e.state === "restart");
                const openUpdates = () => openPage(links(ref).Install);
                return (
                  <div
                    key={g.cve}
                    class="se-row se-rowtop se-cve"
                    data-se-row
                    role="listitem"
                    tabIndex={0}
                    onKeyDown={(e) => rowKeys(e, { open: () => openPage(links(ref).Install) })}
                    onContextMenu={(e) => menu.open(e, [{ label: "Open updates page", run: openUpdates }], g.cve)}
                  >
                    <div class="se-rowmain">
                      <div class="se-cvehead">
                        <a href={safeLink(item.link, item.cve)} target="_blank" rel="noopener noreferrer">
                          {item.cve}
                        </a>
                        <span class="se-tag idle">{item.severity_label || "Unknown"}</span>
                        {g.attacked && <span class="se-tag bad">Attacked</span>}
                        {item.epss != null && (
                          <span class="se-note">EPSS {(Number(item.epss) * 100).toFixed(1)}%</span>
                        )}
                      </div>
                      <span class="se-cve-summary">{item.summary || "No summary"}</span>
                      {g.entries.map((e, i) => (
                        <small class="se-detail se-mono" key={`${e.package}-${e.installed}-${i}`}>
                          {e.package} {e.installed || "unknown"}
                          {e.fixed ? ` → ${e.fixed}` : ""} · {e.state_label}
                          {e.note ? ` (${e.note})` : ""}
                        </small>
                      ))}
                      <div class="se-cveacts">
                        <button type="button" class="dk-btn touch-only" onClick={openUpdates}>
                          Open updates page
                        </button>
                        {waiting.length > 0 && (
                          <button type="button" class="dk-btn" onClick={openUpdates}>
                            Install on {server.name}
                          </button>
                        )}
                        {restarts.length > 0 && (
                          <button type="button" class="dk-btn" onClick={openUpdates}>
                            Restart {server.name}
                          </button>
                        )}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
          {groups.length > 15 && (
            <div class="se-inline">
              <button type="button" class="dk-btn" onClick={() => setShowAll((v) => !v)}>
                {showAll ? "Show first 15" : `Show all ${groups.length}`}
              </button>
            </div>
          )}
          {data.notes?.length > 0 && (
            <ul class="se-plainlist">
              {data.notes.map((n, i) => (
                <li key={i}>{n}</li>
              ))}
            </ul>
          )}
        </>
      )}
      {menu.node}
    </section>
  );
}
