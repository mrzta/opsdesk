// All managed servers and Windows PCs in one sortable table; a row opens to today's body.
import { ChevronDown } from "lucide-preact";
import { useMemo, useState } from "preact/hooks";
import type { Device } from "../../types";
import { clock, plural } from "./common";
import { dur } from "../../format";
import { CveCount, serverCveNumbers, type CvesResult } from "./cves";
import type { AutoAction } from "./overview";
import { ServerBody } from "./server-body";
import {
  deviceForHost,
  installedWhen,
  type OvServer,
  serverWindow,
  waitSince,
} from "./overview-types";

type SortKey =
  | "name"
  | "security"
  | "other"
  | "containers"
  | "cves"
  | "waiting"
  | "restart"
  | "up"
  | "installed"
  | "next"
  | "safe";

function matches(s: OvServer, filter: string): boolean {
  if (!filter) return true;
  if (filter === "security") return (s.pending.security ?? 0) > 0;
  if (filter === "other") return (s.pending.other ?? 0) > 0;
  if (filter === "containers") return (s.pending.containers ?? 0) > 0;
  if (filter === "restart") return s.restart.required;
  if (filter === "failed") return !!s.unresolved_failure;
  return true;
}

function cveOf(cves: CvesResult | null, hostId: string) {
  const s = cves?.servers.find((x) => x.host_id === hostId);
  if (!cves || !s || !s.ok) return null;
  return serverCveNumbers(cves, hostId);
}

function sortValue(s: OvServer, key: SortKey, cves: CvesResult | null): number | string {
  switch (key) {
    case "name":
      return s.name.toLowerCase();
    case "security":
      return s.pending.security ?? -1;
    case "other":
      return s.pending.other ?? -1;
    case "containers":
      return s.pending.containers ?? -1;
    case "cves":
      return cveOf(cves, s.host_id)?.fixable ?? -1;
    case "waiting":
      return s.waiting_since || Number.MAX_SAFE_INTEGER;
    case "restart":
      return s.restart.required ? -(s.restart.since || 0) : Number.MAX_SAFE_INTEGER;
    case "up":
      return s.booted_at || 0;
    case "installed":
      return s.last_install?.at || 0;
    case "next":
      return s.next_auto || Number.MAX_SAFE_INTEGER;
    case "safe":
      return s.safe_copy.possible ? 1 : 0;
  }
}

function Count({ value, bad, off, dash }: { value: number | null; bad?: boolean; off?: boolean; dash?: boolean }) {
  if (dash && value === null) return <span class="uo-muted">None</span>;
  if (value === null) return <span class="uo-muted">unknown</span>;
  const cls = value === 0 ? "uo-zero" : bad && !off ? "uo-bad" : "";
  return <span class={cls}>{value}</span>;
}

function SortHead({
  label,
  col,
  sort,
  onSort,
  className,
}: {
  label: string;
  col: SortKey;
  sort: { key: SortKey; dir: "asc" | "desc" };
  onSort: (key: SortKey) => void;
  className?: string;
}) {
  const active = sort.key === col;
  const ariaSort = active ? (sort.dir === "asc" ? "ascending" : "descending") : "none";
  return (
    <th scope="col" aria-sort={ariaSort} class={className}>
      <button type="button" class={`uo-sort${active ? " on" : ""}`} onClick={() => onSort(col)}>
        {label} <span aria-hidden="true">{active ? (sort.dir === "asc" ? "↑" : "↓") : "↕"}</span>
      </button>
    </th>
  );
}

function stateOf(s: OvServer): string {
  if (s.offline) return "Switched off";
  if (s.restart.restarting) return "Restarting";
  if (!s.supported) return s.unsupported_reason || "No support";
  if (s.is_windows && s.windows_sent === false) return "Update the app";
  if (s.gone) return "Deleted in Proxmox";
  if (!s.ok && s.checked) return "Check failed";
  if (!s.checked) return "Not checked";
  if (s.restart.required) return "Restart needed";
  if ((s.pending.total ?? 0) > 0) return "Updates waiting";
  return "Up to date";
}

function waitsLine(s: OvServer, cves: CvesResult | null): string {
  const parts: string[] = [];
  if (s.pending.security) parts.push(`${s.pending.security} security`);
  if (s.pending.other) parts.push(`${s.pending.other} other`);
  if (s.pending.containers) parts.push(`${plural(s.pending.containers, "container")}`);
  const t = cveOf(cves, s.host_id);
  if (t?.fixable) parts.push(`${t.fixable} CVE${t.fixable === 1 ? "" : "s"} you can fix`);
  else if (t?.noFix) parts.push(`${t.noFix} without a fix`);
  if (t?.attacked) parts.push(`${t.attacked} attacked`);
  if (!parts.length) return s.checked && s.ok ? "Nothing waiting" : "What waits is unknown";
  return parts.join(" · ");
}

function nextLine(s: OvServer): string {
  if (s.next_auto) return `Next install ${clock(s.next_auto)}`;
  return s.next_note || "";
}

export function ServersSection({
  servers,
  devices,
  cves,
  filter,
  onClearFilter,
  open,
  onToggle,
  onActed,
  phone = false,
  autoAction,
  onAutoDone,
}: {
  servers: OvServer[];
  devices: Device[];
  cves: CvesResult | null;
  filter: string;
  onClearFilter: () => void;
  open: Set<string>;
  onToggle: (hostId: string) => void;
  onActed: () => void;
  phone?: boolean;
  autoAction?: AutoAction | null;
  onAutoDone?: () => void;
}) {
  const [sort, setSort] = useState<{ key: SortKey; dir: "asc" | "desc" }>({ key: "name", dir: "asc" });
  const onSort = (key: SortKey) =>
    setSort((s) => (s.key === key ? { key, dir: s.dir === "asc" ? "desc" : "asc" } : { key, dir: "asc" }));
  const rows = useMemo(() => {
    const filtered = servers.filter((s) => matches(s, filter));
    const sorted = [...filtered].sort((a, b) => {
      const av = sortValue(a, sort.key, cves);
      const bv = sortValue(b, sort.key, cves);
      let cmp = typeof av === "number" && typeof bv === "number" ? av - bv : String(av).localeCompare(String(bv));
      if (cmp === 0) cmp = a.name.localeCompare(b.name);
      return sort.dir === "asc" ? cmp : -cmp;
    });
    return sorted;
  }, [servers, filter, sort, cves]);

  if (!servers.length) {
    return (
      <section class="pn" id="uo-servers" aria-label="Servers">
        <div class="pn-h"><h2 class="ph-section">Servers</h2></div>
        <p class="s err inline">No managed servers yet. <a href="/app/add">Add one</a>.</p>
      </section>
    );
  }

  const head = (
    <div class="pn-h">
      <h2 class="ph-section">Servers</h2>
      <span class="s">
        {filter ? `Showing ${rows.length} of ${servers.length}` : `${servers.length} ${servers.length === 1 ? "machine" : "machines"}`}
      </span>
      {filter && <button type="button" class="bt uo-clear" onClick={onClearFilter}>Clear filter</button>}
    </div>
  );

  if (phone) {
    return (
      <section class="pn uo-servers" id="uo-servers" aria-label="Servers">
        {head}
        {!rows.length ? (
          <p class="s err inline">No servers match this filter.</p>
        ) : (
          <div class="uo-srv-cards">
            {rows.map((s) => {
              const isOpen = open.has(s.host_id);
              const dev = deviceForHost(devices, s.host_id);
              const next = nextLine(s);
              return (
                <div class={`uo-srv-card${isOpen ? " is-open" : ""}`} id={`uo-srv-${s.host_id}`} key={s.host_id}>
                  <button
                    type="button"
                    class="uo-srv-card-btn"
                    aria-expanded={isOpen}
                    aria-controls={`uo-body-${s.host_id}`}
                    onClick={() => onToggle(s.host_id)}
                  >
                    <ChevronDown size={16} aria-hidden="true" />
                    <span class="uo-card-line uo-card-name">
                      <strong>{s.name}</strong>
                      <small>{stateOf(s)}</small>
                    </span>
                    <span class="uo-card-line">{waitsLine(s, cves)}</span>
                    {next && <span class="uo-card-line uo-card-next">{next}</span>}
                  </button>
                  {isOpen && (
                    <div class="uo-detail" id={`uo-body-${s.host_id}`}>
                      <ServerBody
                        server={s}
                        device={dev}
                        cves={cves}
                        onActed={onActed}
                        autoAction={autoAction?.host_id === s.host_id ? autoAction : null}
                        onAutoDone={onAutoDone}
                      />
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
    );
  }

  return (
    <section class="pn uo-servers" id="uo-servers" aria-label="Servers">
      {head}
      {!rows.length ? (
        <p class="s err inline">No servers match this filter.</p>
      ) : (
        <div class="uo-table-wrap uo-srv-wrap">
          <table class="uo-table uo-srv-table">
            <thead>
              <tr>
                <SortHead label="Server" col="name" sort={sort} onSort={onSort} />
                <SortHead label="Security" col="security" sort={sort} onSort={onSort} />
                <SortHead label="Other" col="other" sort={sort} onSort={onSort} />
                <SortHead label="Containers" col="containers" sort={sort} onSort={onSort} />
                <SortHead label="CVEs" col="cves" sort={sort} onSort={onSort} />
                <SortHead label="Waiting since" col="waiting" sort={sort} onSort={onSort} />
                <SortHead label="Restart" col="restart" sort={sort} onSort={onSort} />
                <SortHead label="Up since" col="up" sort={sort} onSort={onSort} />
                <SortHead label="Last installed" col="installed" sort={sort} onSort={onSort} />
                <SortHead label="Next automatic" col="next" sort={sort} onSort={onSort} />
                <SortHead label="Safe copy" col="safe" sort={sort} onSort={onSort} />
              </tr>
            </thead>
            {rows.map((s) => {
              const isOpen = open.has(s.host_id);
              const dev = deviceForHost(devices, s.host_id);
              const li = s.last_install;
              const off = s.offline;
              return (
                <tbody key={s.host_id} class={`uo-srv-group${off ? " is-off" : ""}`}>
                  <tr
                    id={`uo-srv-${s.host_id}`}
                    class={`uo-srv-row${isOpen ? " is-open" : ""}`}
                    onClick={() => onToggle(s.host_id)}
                  >
                    <td data-label="Server" class="uo-cell-name">
                      <button
                        type="button"
                        class="uo-open-btn"
                        aria-expanded={isOpen}
                        aria-controls={`uo-body-${s.host_id}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          onToggle(s.host_id);
                        }}
                      >
                        <ChevronDown size={16} aria-hidden="true" />
                        <span>
                          <strong>{s.name}</strong>
                          <small>{s.system || "system unknown"}</small>
                          {off && <small class="uo-off-note">Switched off · last known {serverWindow(s.checked)} ago</small>}
                          {!s.supported && <small class="warn-text">{s.unsupported_reason || "System without support"}</small>}
                        </span>
                      </button>
                      {!s.supported && s.is_local && <a href="/app/add?self">Add it as a server</a>}
                    </td>
                    <td data-label="Security"><Count value={s.pending.security} bad off={off} /></td>
                    <td data-label="Other"><Count value={s.pending.other} off={off} /></td>
                    <td data-label="Containers"><Count value={s.pending.containers} off={off} dash /></td>
                    <td data-label="CVEs"><CveCount host={s.host_id} data={cves} /></td>
                    <td data-label="Waiting since" class="uo-nowrap">
                      {s.waiting_since ? (
                        <span title={waitSince(s.waiting_since)}>{waitSince(s.waiting_since)}</span>
                      ) : (s.pending.total ?? 0) > 0 ? (
                        <span class="uo-muted">unknown</span>
                      ) : (
                        <span class="uo-muted">None</span>
                      )}
                    </td>
                    <td data-label="Restart" class="uo-cell-restart">
                      {s.restart.required ? (
                        <>
                          <strong class={off ? "" : "uo-warn"}>{s.is_windows ? "Restart to finish" : "Needed"}</strong>
                          <small>
                            {s.is_windows
                              ? s.restart.since ? `waiting ${waitSince(s.restart.since)}` : "why unknown"
                              : `${s.restart.reason || "why unknown"}${s.restart.since ? ` · ${waitSince(s.restart.since)}` : ""}`}
                          </small>
                        </>
                      ) : s.pending.known || s.is_windows ? (
                        <span class="uo-muted">Not needed</span>
                      ) : (
                        <span class="uo-muted">unknown</span>
                      )}
                    </td>
                    <td data-label="Up since" class="uo-nowrap">
                      {s.booted_at ? serverWindow(s.booted_at) : <span class="uo-muted">unknown</span>}
                    </td>
                    <td data-label="Last installed" class="uo-cell-installed">
                      {li ? (
                        <>
                          <strong>{installedWhen(li.at)}</strong>
                          <small>
                            <span class={li.result === "failed" ? "bad-text" : ""}>{li.result || "unknown"}</span>
                            {li.count !== null ? ` · ${plural(li.count, "package")}` : " · packages unknown"}
                            {li.duration_secs ? ` · ${dur(li.duration_secs)}` : ""}
                          </small>
                        </>
                      ) : (
                        <span class="uo-muted">never</span>
                      )}
                    </td>
                    <td data-label="Next automatic">
                      {s.next_auto ? (
                        <span>{clock(s.next_auto)}</span>
                      ) : (
                        <span class="uo-muted">{s.next_note || "unknown"}</span>
                      )}
                    </td>
                    <td data-label="Safe copy" class="uo-cell-safe">
                      {s.safe_copy.possible ? <strong class="uo-ok">Yes</strong> : <strong>No</strong>}
                    </td>
                  </tr>
                  {isOpen && (
                    <tr class="uo-detail-row">
                      <td colSpan={11}>
                        <div class="uo-detail" id={`uo-body-${s.host_id}`}>
                          <ServerBody
                            server={s}
                            device={dev}
                            cves={cves}
                            onActed={onActed}
                            autoAction={autoAction?.host_id === s.host_id ? autoAction : null}
                            onAutoDone={onAutoDone}
                          />
                        </div>
                      </td>
                    </tr>
                  )}
                </tbody>
              );
            })}
          </table>
        </div>
      )}
    </section>
  );
}
