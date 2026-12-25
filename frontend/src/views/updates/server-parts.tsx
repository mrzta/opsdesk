// Extended parts of an opened server row: full package table, old-code lists and a Windows PC body.
import type { ComponentChildren } from "preact";
import { ago, bytes, dur } from "../../format";
import type { Device } from "../../types";
import type { CvesResult } from "./cves";
import { clock } from "./common";
import { type OvPackage, type OvServer, waitSince } from "./overview-types";
import type { AutoAction } from "./overview";
import { WindowsUpdatesPanel } from "./windows-panel";

function Since({ ts }: { ts: number }) {
  return <span>{ts ? `${waitSince(ts)} ago` : "unknown"}</span>;
}

function PackageCves({
  serverId,
  pkg,
  cves,
}: {
  serverId: string;
  pkg: OvPackage;
  cves?: CvesResult | null;
}) {
  const src = pkg.source || pkg.name;
  const kernel = /^linux-(image|headers|meta|generic|modules|signed|virtual|raspi)/.test(pkg.name) || /^linux/.test(src);
  const rows = (cves?.items ?? []).filter(
    (r) =>
      r.server_id === serverId
      && r.state === "waiting"
      && (r.package === src || r.package === pkg.name || (kernel && r.package === "linux")),
  );
  if (!rows.length) return null;
  return (
    <span class="uo-pkg-cves">
      {rows.map((r) => (
        <a
          key={r.cve}
          class={`uo-pkg-cve${r.attacked ? " is-attacked" : ""}`}
          href={/^https:\/\//i.test(r.link || "")
            ? r.link
            : `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(r.cve)}`}
          target="_blank"
          rel="noopener noreferrer"
          title={[r.cve, r.summary, r.state_label].filter(Boolean).join(": ")}
        >
          {r.cve}
        </a>
      ))}
    </span>
  );
}

export function PackageTable({
  packages,
  serverId = "",
  cves,
}: {
  packages: OvPackage[];
  serverId?: string;
  cves?: CvesResult | null;
}) {
  if (!packages.length) return null;
  return (
    <div class="uo-sub">
      <h2 class="ph-section">Waiting updates</h2>
      <div class="uo-table-wrap">
        <table class="uo-table uo-pkg-table">
          <thead>
            <tr>
              <th scope="col">Package</th>
              <th scope="col">Installed → New</th>
              <th scope="col">Kind</th>
              <th scope="col">CVEs fixed</th>
              <th scope="col">What it touches</th>
              <th scope="col">Waiting since</th>
              <th scope="col">Changes</th>
            </tr>
          </thead>
          <tbody>
            {packages.map((p) => (
              <tr key={p.name}>
                <td data-label="Package"><strong class="mono">{p.name}</strong></td>
                <td data-label="Installed → New" class="mono uo-ver">
                  {p.current || "unknown"} → {p.new || "unknown"}
                </td>
                <td data-label="Kind">{p.security ? <span class="up-t bad">security</span> : <span class="up-t">other</span>}</td>
                <td data-label="CVEs fixed" class="uo-pkg-cves-cell">
                  <PackageCves serverId={serverId} pkg={p} cves={cves} />
                </td>
                <td data-label="What it touches">{p.touches || "None"}</td>
                <td data-label="Waiting since"><Since ts={p.waiting_since} /></td>
                <td data-label="Changes">
                  {p.changelog ? <a href={p.changelog} target="_blank" rel="noreferrer">Changes</a> : "None"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function OldCode({ restart }: { restart: OvServer["restart"] }) {
  const services = restart.services ?? [];
  const containers = restart.containers ?? [];
  if (!services.length && !containers.length) return null;
  return (
    <section class="uo-card">
      <h2 class="ph-section">Still running old code until restarted</h2>
      <ul class="uo-lines">
        {services.map((s) => <li key={s}><code>{s}</code><small>service</small></li>)}
        {containers.map((c) => <li key={`${c.kind || ""}-${c.name}`}><code>{c.name}</code><small>container</small></li>)}
      </ul>
    </section>
  );
}

export function CveCard({ server, cves }: { server: OvServer; cves?: CvesResult | null }) {
  const rows = (cves?.items ?? []).filter((r) => r.server_id === server.host_id);
  if (!rows.length) return null;
  const fixable = new Set(rows.filter((r) => r.fixable || r.state === "waiting" || r.state === "restart").map((r) => r.cve));
  const noFix = new Set(rows.filter((r) => r.state === "no_fix").map((r) => r.cve));
  const attacked = new Set(rows.filter((r) => r.attacked).map((r) => r.cve));
  const rank: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
  const sorted = [...rows].sort((a, b) => {
    if (a.attacked !== b.attacked) return a.attacked ? -1 : 1;
    const av = rank[String(a.severity_label || a.severity).toLowerCase()] || 0;
    const bv = rank[String(b.severity_label || b.severity).toLowerCase()] || 0;
    if (av !== bv) return bv - av;
    return (b.epss ?? -1) - (a.epss ?? -1);
  }).slice(0, 5);
  const show = () => {
    window.dispatchEvent(new CustomEvent("updates:cve-filter", { detail: { hostId: server.host_id, state: fixable.size ? "fixable" : "no_fix" } }));
  };
  return (
    <section class="uo-card">
      <h2 class="ph-section">CVEs on this server</h2>
      <div class="uo-card-facts">
        <span><strong>{fixable.size}</strong> you can fix</span>
        <span><strong>{noFix.size}</strong> no fix yet</span>
        <span><strong>{attacked.size}</strong> attacked</span>
      </div>
      <ul class="uo-cve-list">
        {sorted.map((r) => (
          <li key={`${r.cve}-${r.package}`}>
            <a href={/^https:\/\//i.test(r.link || "") ? r.link : `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(r.cve)}`} target="_blank" rel="noopener noreferrer">
              {r.cve}
            </a>
            <span>{r.package}</span>
            <span class={r.attacked && (r.fixable || r.state === "waiting" || r.state === "restart") ? "uo-cve-attacked" : ""}>{r.severity_label || r.severity || "Severity unknown"}</span>
            <small>{r.state === "no_fix" ? "no fix yet" : "fixed by an update"}</small>
          </li>
        ))}
      </ul>
      <button type="button" class="btn-link" onClick={show}>Show all in the CVE list</button>
    </section>
  );
}

export function SystemCard({ server }: { server: OvServer }) {
  const host = server.restart;
  const running = host.kernel_running;
  const newest = host.kernel_installed;
  const items: ComponentChildren[] = [];
  if (server.system) items.push(<span key="system">{server.system}</span>);
  if (running) items.push(<span key="running">Running kernel {running}{newest && newest !== running ? ` · newest installed ${newest}` : ""}</span>);
  if (server.booted_at) items.push(<span key="up">Up since {ago(server.booted_at)}</span>);
  if (!server.supported) items.push(<span key="support">{server.support.ends ? `End of support ${server.support.ends}` : server.unsupported_reason || "System without support"}</span>);
  else if (server.support.known && server.support.ends) items.push(<span key="support">End of support {server.support.ends}</span>);
  if (typeof server.space.root_free_mb === "number") items.push(<span key="space">{bytes(server.space.root_free_mb * 1024 * 1024)} free on /</span>);
  if (!items.length) return null;
  return <section class="uo-card"><h2 class="ph-section">This system</h2><div class="uo-card-lines">{items}</div></section>;
}

export function AutoCard({ server }: { server: OvServer }) {
  const auto = server.auto;
  if (!auto.enabled && !server.next_auto && !server.next_note) return null;
  const restart = auto.restart && auto.restart !== "never"
    ? auto.restart.replace(/^weekday:/, "Weekday: ")
    : "No automatic restart";
  return (
    <section class="uo-card">
      <h2 class="ph-section">Automatic updates</h2>
      <div class="uo-card-lines">
        {server.next_auto > 0 && <span>Next {clock(server.next_auto)}</span>}
        {server.next_note && <span>{server.next_note}</span>}
        {auto.what && <span>{auto.what}</span>}
        {auto.rule && <span>{auto.rule}{auto.start && auto.end ? ` · ${auto.start}-${auto.end}` : ""}</span>}
        <span>Restart: {restart}</span>
        {server.freeze && <span>Paused until {server.freeze.end || "the pause ends"}{server.freeze.reason ? ` · ${server.freeze.reason}` : ""}</span>}
      </div>
      <a class="btn-link" href="/app/updates/schedule">Schedule</a>
    </section>
  );
}

export function LastInstallsCard({ server }: { server: OvServer }) {
  const runs = (server.last_runs ?? []).slice(0, 3);
  if (!runs.length) return null;
  return (
    <section class="uo-card">
      <h2 class="ph-section">Last installs</h2>
      <ul class="uo-last-list">
        {runs.map((r, i) => (
          <li key={`${r.at}-${i}`}>
            <strong>{r.at ? clock(r.at) : "Time unknown"}</strong>
            <small>{[r.duration_secs ? dur(r.duration_secs) : "", r.result === "ok" ? "installed" : r.result || "result unknown"].filter(Boolean).join(" · ")}</small>
            <span>{r.count === null ? "Count unknown" : `${r.count} package${r.count === 1 ? "" : "s"}`}{r.packages.length ? ` · ${r.packages.slice(0, 3).join(", ")}` : ""}</span>
          </li>
        ))}
      </ul>
      <a class="btn-link" href="/app/updates/history">History</a>
    </section>
  );
}

export function ContainersCard({ server }: { server: OvServer }) {
  if (!server.containers.length) return null;
  return (
    <section class="uo-card">
      <h2 class="ph-section">Containers</h2>
      <ul class="uo-last-list">
        {server.containers.map((c) => (
          <li key={`${c.path}-${c.image}`}>
            <strong>{c.image || c.stack || "Container"}</strong>
            <span>{c.newer ? "New image waiting" : "Image is current"} · {c.updates_by === "off" ? "manual updates" : `updates by ${c.updates_by}`}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}

export function SafeCopyCard({ server }: { server: OvServer }) {
  if (!server.safe_copy.possible) return null;
  return (
    <section class="uo-card">
      <h2 class="ph-section">Safe copy</h2>
      <div class="uo-card-lines">
        <span>Snapshot on {server.safe_copy.pve_host_name || "Proxmox"} before installing</span>
        {server.safe_copy.soak_days ? <span>Kept {server.safe_copy.soak_days} days</span> : null}
      </div>
    </section>
  );
}

export function WindowsBody({
  server,
  device,
  cves,
  onActed,
  autoAction,
  onAutoDone,
}: {
  server: OvServer;
  device?: Device;
  cves?: CvesResult | null;
  onActed?: () => void;
  autoAction?: AutoAction | null;
  onAutoDone?: () => void;
}) {
  if (!server.windows_sent) {
    const href = `/app/devices/${encodeURIComponent(device?.id ?? `host-${server.host_id}`)}`;
    return (
      <div class="uo-status">
        <span class="uo-status-dot" aria-hidden="true" />
        <strong>Update the OpsDesk app on this PC to see Windows updates.</strong>
        <div class="uo-status-actions"><a class="up-more" href={href}>All details</a></div>
      </div>
    );
  }
  return (
    <div class="uo-win-body">
      <WindowsUpdatesPanel server={server} device={device} onActed={onActed} cves={cves} autoAction={autoAction} onAutoDone={onAutoDone} />
      <div class="uo-card-grid">
        <CveCard server={server} cves={cves} />
        <SystemCard server={server} />
        <AutoCard server={server} />
        <LastInstallsCard server={server} />
      </div>
    </div>
  );
}
