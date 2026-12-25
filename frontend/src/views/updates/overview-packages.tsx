// Packages across servers: one row per package (Windows updates grouped by KB), search and filter.
import { useEffect, useMemo, useState } from "preact/hooks";
import { FoldPanel } from "./overview-fold";
import { waitSince, type OvPackageRow } from "./overview-types";

export type PkgFilter = "security" | "all" | "restart";

export function PackagesSection({
  packages,
  filter,
  setFilter,
  query,
  setQuery,
  onOpenServer,
  folded,
}: {
  packages: OvPackageRow[];
  filter: PkgFilter;
  setFilter: (f: PkgFilter) => void;
  query: string;
  setQuery: (q: string) => void;
  onOpenServer: (hostId: string) => void;
  folded: boolean;
}) {
  const [all, setAll] = useState(false);
  useEffect(() => setAll(false), [filter, query]);
  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    const out = packages.filter((p) => {
      if (filter === "security" && !p.security) return false;
      if (filter === "restart" && !p.restart) return false;
      if (!q) return true;
      const hay = [p.name, p.title, p.kb, p.new, p.touches, ...p.servers.map((s) => s.name)].join(" ").toLowerCase();
      return hay.includes(q);
    });
    return out;
  }, [packages, filter, query]);
  const limited = all ? shown : shown.slice(0, 15);
  const tools = (
    <div class="uo-tools">
      <div class="seg uo-seg" role="group" aria-label="Filter packages">
        <button type="button" aria-pressed={filter === "security"} onClick={() => setFilter("security")}>Security</button>
        <button type="button" aria-pressed={filter === "all"} onClick={() => setFilter("all")}>All</button>
        <button type="button" aria-pressed={filter === "restart"} onClick={() => setFilter("restart")}>Needs a restart</button>
      </div>
      <input
        class="search uo-search"
        type="search"
        aria-label="Search packages"
        placeholder="Search packages"
        value={query}
        onInput={(e) => setQuery(e.currentTarget.value)}
      />
    </div>
  );
  const body = !shown.length ? (
    <p class="s err inline">{packages.length ? "No packages match." : "No packages are waiting on any server."}</p>
  ) : (
    <>
      <div class="uo-table-wrap">
        <table class="uo-table uo-pkg-list">
          <thead>
            <tr>
              <th scope="col">Package</th>
              <th scope="col">New version</th>
              <th scope="col">Kind</th>
              <th scope="col">On servers</th>
              <th scope="col">Waiting since</th>
              <th scope="col">What it touches</th>
            </tr>
          </thead>
          <tbody>
            {limited.map((p) => (
              <tr key={p.key}>
                <td data-label="Package">
                  <strong class="mono">{p.name}</strong>
                  {p.kind !== "linux" && <small>{p.kb ? p.kb : p.kind === "app" ? "OpsDesk app" : "Windows update"}</small>}
                </td>
                <td data-label="New version" class="mono">{p.new || ""}</td>
                <td data-label="Kind">
                  {p.security ? <span class="up-t bad">security</span> : <span class="up-t">{p.kind === "linux" ? "other" : p.touches}</span>}
                  {p.restart && <span class="up-t uo-restart-tag">restart</span>}
                </td>
                <td data-label="On servers">
                  <span class="uo-srv-links">
                    {p.servers.map((s) => (
                      <button key={s.host_id} type="button" class="btn-link" onClick={() => onOpenServer(s.host_id)}>
                        {s.name}
                      </button>
                    ))}
                  </span>
                </td>
                <td data-label="Waiting since" class="uo-nowrap">
                  {p.waiting_since ? `${waitSince(p.waiting_since)} ago` : <span class="uo-muted">unknown</span>}
                </td>
                <td data-label="What it touches">{p.touches || "None"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {shown.length > 15 && (
        <div class="uo-more-row">
          <button type="button" class="bt" onClick={() => setAll((v) => !v)}>
            {all ? "Show 15" : `Show all ${shown.length}`}
          </button>
        </div>
      )}
    </>
  );
  return (
    <FoldPanel folded={folded} title={`Packages across servers${shown.length ? ` (${shown.length})` : ""}`} id="uo-packages" tools={tools}>
      {body}
    </FoldPanel>
  );
}
