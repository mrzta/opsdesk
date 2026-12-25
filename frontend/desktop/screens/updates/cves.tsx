// Outstanding CVEs from the stored lists: a list, the one that matters most first, and the chosen one beside it.
import { useEffect, useRef, useState } from "preact/hooks";
import { MoreHorizontal } from "lucide-preact";
import { ago } from "../../../src/format";
import { currentPath } from "../../../src/router";
import type { Device } from "../../../src/types";
import type { CvesItem, CvesResult, CvesServer } from "../../../src/views/updates/cves";
import { deviceForHost } from "../../../src/views/updates/overview-types";
import { onPhone } from "../../bridge";
import { openPage } from "../../nav";
import { closeItem, openItem, overList, useItemScroll } from "../apps/phone";
import { Menu, menuFor, useRead, Wait, type MenuAt } from "./ui";
import { count, moveRows, safeLink, serverPath, show } from "./util";

const RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2 };
const fixable = (r: CvesItem) => r.state === "waiting" || r.state === "restart";
const PAGE = 100;

function order(a: CvesItem, b: CvesItem): number {
  return (
    Number(b.attacked) - Number(a.attacked) ||
    Number(fixable(b)) - Number(fixable(a)) ||
    (RANK[b.severity] ?? 1) - (RANK[a.severity] ?? 1) ||
    (b.epss ?? -1) - (a.epss ?? -1) ||
    a.cve.localeCompare(b.cve)
  );
}

function listName(key: string): string {
  const names: Record<string, string> = { debian: "Debian", cisa: "Attacked-in-the-wild", epss: "EPSS", windows: "Windows MSRC" };
  if (key.startsWith("ubuntu:")) return `Ubuntu ${key.slice(7)}`;
  if (key.startsWith("endoflife:")) return `End-of-support (${key.slice(10)})`;
  return names[key] ?? key;
}

/** Everything that makes this list less than complete, in words. */
function warnings(data: CvesResult, servers: CvesServer[]): string[] {
  const lines: string[] = [];
  if (!data.lists_at) lines.push("The CVE lists have not been read yet.");
  for (const [key, m] of Object.entries(data.lists || {})) {
    if (m.source === "usn") lines.push(`${listName(key)}: only CVEs with a fix are known (the CVE list could not be read).`);
    if (!m.at) lines.push(`${listName(key)} list has not been read yet${m.error ? `: ${m.error}` : ""}.`);
    else if (m.error) lines.push(`${listName(key)} list could not be refreshed (${m.error}); the last good copy is from ${ago(m.at)}.`);
  }
  for (const s of servers) {
    if (!s.ok) lines.push(`${s.name} could not be read${s.error ? `: ${s.error}` : ""}.`);
    if (s.ok && s.supported === false && s.kind === "local") lines.push(`${s.name}: not checked. OpsDesk runs in a container there; add it as a server to check it.`);
    else if (s.ok && s.error) lines.push(`${s.name}: ${s.error.replace(/\.$/, "")}.`);
    if (s.waiting_only) lines.push(`${s.name}: only waiting packages are matched because its installed package list is not known.`);
    if (s.not_checked_packages) lines.push(`${s.name}: ${count(s.not_checked_packages, "package")} not checked yet.`);
    const kernel = s.uncovered_kernel || (s.not_covered || "").includes("not covered by Debian");
    const other = s.uncovered_packages ?? 0;
    if (kernel || other) {
      const what = [kernel && "its kernel", other && `${count(other, "package")} from other sources`].filter(Boolean).join(" and ");
      lines.push(`${s.name}: checked, except ${what}. The system's own CVE list does not cover that.`);
    }
    if (s.eol?.past) lines.push(`${s.name}: ${s.eol.label || s.eol.release} is past end of support (${s.eol.date}).`);
  }
  return lines;
}

export function Cves({ devices, server, setServer }: { devices: Device[]; server: string; setServer: (host: string) => void }) {
  const { data, error, reload } = useRead<CvesResult>("security.cves");
  const [state, setState] = useState("fixable");
  const [attacked, setAttacked] = useState(false);
  const [query, setQuery] = useState("");
  const [chosen, setChosen] = useState("");
  const [shown, setShown] = useState(PAGE);
  const [menu, setMenu] = useState<MenuAt | null>(null);
  // On a phone the chosen one covers the list; Back returns to the list.
  const split = useRef<HTMLDivElement>(null);
  useItemScroll(chosen, split);
  useEffect(() => {
    const back = () => onPhone() && !overList() && setChosen("");
    addEventListener("popstate", back);
    return () => removeEventListener("popstate", back);
  }, []);
  const choose = (cve: string) => {
    if (onPhone()) openItem(currentPath() + location.search, currentPath());
    setChosen(cve);
  };
  if (!data) return <Wait what="The CVE lists" error={error} retry={reload} />;
  if (!data.ready) return <p class="dk-muted">The CVE lists have not been checked yet. The daily job fills this in; nothing is shown as fine.</p>;

  const scope = data.servers.filter((s) => !server || s.host_id === server);
  const groups = new Map<string, CvesItem[]>();
  for (const r of data.items.filter((x) => !server || x.server_id === server).sort(order)) groups.set(r.cve, [...(groups.get(r.cve) ?? []), r]);
  const all = [...groups.values()];
  const can = all.filter((g) => g.some(fixable));
  const none = all.filter((g) => g.some((r) => r.state === "no_fix"));
  const q = query.trim().toLowerCase();
  const list = all.filter((g) => {
    if (attacked && !g.some((r) => r.attacked)) return false;
    // An attacked CVE without a fix is shown in every state.
    const pass = state === "all" || g.some((r) => (state === "fixable" ? fixable(r) : r.state === "no_fix")) || g.some((r) => r.attacked && r.state === "no_fix");
    return pass && (!q || g.some((r) => [r.cve, r.summary, r.package, r.installed, r.fixed, r.severity_label, r.state_label, r.server_name].join(" ").toLowerCase().includes(q)));
  });
  const current = list.find((g) => g[0].cve === chosen) ?? list[0];
  const lines = warnings(data, scope);
  const sum = (key: "unimportant" | "undetermined") => scope.reduce((n, s) => n + (s.totals?.[key] ?? 0), 0);
  const path = (host: string) => serverPath(deviceForHost(devices, host)?.id ?? host);
  const actionsOf = (g: CvesItem[]) =>
    [...new Map(g.filter(fixable).map((r) => [`${r.state} ${r.server_id}`, r])).values()].map((r) => ({
      label: `${r.state === "restart" ? "Restart" : "Install on"} ${r.server_name}`,
      run: () => show(path(r.server_id)),
    }));

  return (
    <>
      <div class="up-head">
        <input type="search" aria-label="Search CVE, package or server" placeholder="Search CVE, package, server" value={query} onInput={(e) => (setQuery(e.currentTarget.value), setShown(PAGE))} />
        <select aria-label="Server" value={server} onChange={(e) => setServer(e.currentTarget.value)}>
          <option value="">All servers</option>
          {data.servers.map((s) => <option key={s.host_id} value={s.host_id}>{s.name}</option>)}
        </select>
        <select aria-label="State" value={state} onChange={(e) => setState(e.currentTarget.value)}>
          <option value="fixable">You can fix ({can.length})</option>
          <option value="no_fix">Without a fix ({none.length})</option>
          <option value="all">All open ({all.length})</option>
        </select>
        <label class="up-check"><input type="checkbox" checked={attacked} onChange={(e) => setAttacked(e.currentTarget.checked)} /> Attacked in the wild</label>
      </div>
      <p class="dk-muted">
        {all.filter((g) => g.some((r) => r.attacked)).length} attacked in the wild
        {sum("unimportant") ? ` · ${sum("unimportant")} unimportant ignored` : ""}
        {sum("undetermined") ? ` · ${sum("undetermined")} undetermined` : ""}
        {data.lists_at ? ` · lists from ${ago(data.lists_at)}` : ""}
      </p>
      {lines.length > 0 && (
        <details class="up-warn">
          <summary>{count(lines.length, "thing")} this list does not cover fully</summary>
          {lines.map((l, i) => <p key={i}>{l}</p>)}
          <button type="button" class="dk-link" onClick={() => openPage("/add?self")}>Add this computer as a server</button>
        </details>
      )}
      <div class={`up-split up-cves${chosen ? " up-cves-selected" : ""}`} ref={split}>
        <div class="up-scroll" onKeyDown={moveRows}>
          {list.slice(0, shown).map((g) => {
            const r = g[0];
            const items = [...actionsOf(g), { label: "Read about it", href: safeLink(r.link, r.cve), run: () => {} }];
            return (
              <div class="up-rowwrap" key={r.cve}>
                <button
                  type="button"
                  data-row
                  data-follow
                  class={`up-row${current === g ? " on" : ""}`}
                  aria-current={current === g ? "true" : undefined}
                  onClick={() => choose(r.cve)}
                  onContextMenu={menuFor(setMenu, () => items)}
                >
                  <span class={`up-dot ${r.attacked ? "bad" : g.some(fixable) ? "warn" : "idle"}`} aria-hidden="true" />
                  <span class="up-name">{r.cve} <small>{r.package}</small></span>
                  <span class="up-state">{r.severity_label || "Unknown"}</span>
                </button>
                <button
                  type="button"
                  class="up-rowmore touch-more"
                  aria-label={`Actions for ${r.cve}`}
                  aria-haspopup="menu"
                  onClick={(e) => {
                    const box = e.currentTarget.getBoundingClientRect();
                    if (!onPhone()) setChosen(r.cve); // there it would cover the list behind its menu
                    setMenu({ x: box.left, y: box.bottom + 4, items });
                  }}
                >
                  <MoreHorizontal size={18} aria-hidden="true" />
                </button>
              </div>
            );
          })}
          {!list.length && (
            <p class="dk-muted">
              {!all.length ? "No open CVEs in the stored lists." : state === "fixable" && !can.length ? "No CVEs you can fix in the stored lists." : "No CVEs match these filters."}
            </p>
          )}
          {list.length > shown && <button type="button" class="dk-btn up-sm" onClick={() => setShown(shown + PAGE)}>Show more ({list.length - shown} left)</button>}
        </div>
        <div class="up-pane">
          {current && (
            <>
              <button type="button" class="dk-link phone-back" onClick={() => (overList() ? closeItem("") : setChosen(""))}>All CVEs</button>
              <h3><a href={safeLink(current[0].link, current[0].cve)} target="_blank" rel="noopener noreferrer">{current[0].cve}</a></h3>
              <p>{current.find((r) => r.summary)?.summary || "No summary"}</p>
              <p class="dk-muted">
                Severity {current[0].severity_label || "unknown"}
                {current[0].epss != null ? ` · EPSS ${(current[0].epss * 100).toFixed(1)}%` : ""}
                {current.some((r) => r.attacked) ? ` · attacked in the wild${current[0].attacked_date ? ` since ${current[0].attacked_date}` : ""}` : ""}
              </p>
              <div class="up-acts">
                {actionsOf(current).map((a) => <button type="button" class="dk-btn up-sm" key={a.label} onClick={a.run}>{a.label}</button>)}
              </div>
              {current.map((r, i) => (
                <div class="up-item" key={i}>
                  <b>{r.server_name}</b>
                  <span>{r.package} {r.installed || "unknown"}{r.fixed ? ` → ${r.fixed}` : ""}</span>
                  <small>{r.state_label}{r.note ? ` · ${r.note}` : ""}</small>
                </div>
              ))}
            </>
          )}
          {data.notes?.map((n, i) => <p class="dk-muted up-note" key={i}>{n}</p>)}
        </div>
      </div>
      {menu && <Menu at={menu} close={() => setMenu(null)} />}
    </>
  );
}
