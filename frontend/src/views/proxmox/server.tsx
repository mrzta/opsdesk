// One Proxmox server on the right: its state, guests, storage and tasks.
import { useRef, useState } from "preact/hooks";
import { bytes, dur } from "../../format";
import { useDevices } from "../../store";
import { usePlus } from "../../plus";
import {
  backupWhen, guestName, guestPath, guestType, keepHostOf, kindWord, pctTone, show, hostPath,
  summariesWithLive, sortGuests, statusTone, statusWord, type GuestRow, type HostData, type PveGuestSummary,
  type PveHost, type PveStats, type Part,
} from "./data";
import { openCreateCt, openCreateVm } from "./create";
import { openApplianceDownload, openIsoDownload } from "./downloads";
import { openRestore } from "./restore";
import { JobPanel, TasksScreen } from "./tasks";
import { Storage } from "./storage";
import { guestMenuItems } from "./guest-actions";
import { Menu, menuPoint, moveRows, type MenuAt } from "./menu";
import { Meter, Nothing, State } from "./bits";
import { failText } from "../../crash";
import { PageTabs } from "../../page-head";

const TABS: [Part, string][] = [["guests", "Guests"], ["storage", "Storage"], ["tasks", "Tasks"]];

function NodeFigures({ stats }: { stats: PveStats | null }) {
  if (!stats?.nodes?.length) return null;
  return (
    <div class="px-nodes">
      {stats.nodes.map((n) => {
        const cpu = Math.round(n.cpu * 1000) / 10;
        const mem = n.maxmem ? (100 * n.mem) / n.maxmem : 0;
        const disk = n.maxdisk ? (100 * n.disk) / n.maxdisk : 0;
        return (
          <section class="px-node" key={n.node} aria-label={`Node ${n.node}`}>
            <div class="px-head">
              <h2 class="ph-section">Node {n.node}</h2>
              <State tone={n.status === "online" ? "ok" : "bad"}>{n.status === "online" ? "Online" : "Offline"}</State>
              <span class="dk-muted px-cut">{n.pveversion || n.cpu_model || ""}</span>
            </div>
            <div class="px-nodefigs">
              <span>CPU</span><Meter value={cpu} text={`${cpu}% of ${n.maxcpu}`} tone={pctTone(cpu)} />
              <span>Memory</span><Meter value={mem} text={`${bytes(n.mem)} of ${bytes(n.maxmem)}`} tone={pctTone(mem)} />
              <span>System disk</span><Meter value={disk} text={`${bytes(n.disk)} of ${bytes(n.maxdisk)}`} tone={pctTone(disk)} />
              <span>Uptime</span><span class="px-num">{n.uptime ? dur(n.uptime) : "—"}</span>
            </div>
          </section>
        );
      })}
    </div>
  );
}

export function Server({ host, part, data, changed }: { host: PveHost; part: Part; data: HostData; changed: () => void }) {
  const { devices } = useDevices();
  const [find, setFind] = useState("");
  const [filter, setFilter] = useState<"all" | "running" | "stopped">("all");
  const [picked, setPicked] = useState("");
  const [menu, setMenu] = useState<MenuAt | null>(null);
  const [say, setSay] = useState<{ text: string; bad?: boolean } | null>(null);
  const [powerBusy, setPowerBusy] = useState(false);
  const powerLock = useRef(false);

  const hostId = host.host_id;
  const node = data.node;
  const view = data.view;
  const ctx = { hostId, hostName: host.name, node, onDone: changed };
  const keep = keepHostOf(host, data.hosts, "");

  async function simple(fn: () => Promise<unknown>, done: string) {
    if (powerLock.current) return;
    powerLock.current = true;
    setPowerBusy(true);
    try {
      await fn();
      setSay({ text: done });
      changed();
    } catch (e) {
      setSay({ text: failText(e), bad: true });
    } finally {
      powerLock.current = false;
      setPowerBusy(false);
    }
  }

  usePlus(() => node && view ? [
    { label: "Container", run: () => openCreateCt(ctx) },
    { label: "Virtual machine", run: () => openCreateVm(ctx) },
    { label: "Restore a backup", run: () => openRestore({ ...ctx, backupStorages: view.backup_storages }) },
    { label: "System image (ISO)", run: () => openIsoDownload(ctx) },
    { label: "Container template", run: () => openApplianceDownload(ctx) },
  ] : []);

  const rows = sortGuests(summariesWithLive(view, data.stats));
  const q = find.trim().toLowerCase();
  const shown = rows.filter((g) => {
    if (filter === "running" && g.status !== "running") return false;
    if (filter === "stopped" && g.status === "running") return false;
    return !q || `${g.name} ${g.vmid} ${kindWord(g.kind)}`.toLowerCase().includes(q);
  });
  const many = rows.length > 6;
  const pickedShown = shown.some((g) => `${g.node}/${g.kind}/${g.vmid}` === picked);

  const addrOf = (g: PveGuestSummary) => {
    if (!g.device_id) return "—";
    const d = devices.find((x) => x.id === g.device_id);
    if (!d) return "—";
    return d.address || d.vpn?.ip || (d.this_server ? "This server" : "—");
  };

  const openMenu = (g: GuestRow, at: { x: number; y: number }) => {
    const hostName = view?.host_name || host.name;
    const ref = {
      hostId, hostName, node: g.node, kind: g.kind, vmid: g.vmid, name: guestName(g), status: g.status,
      thisServer: g.this_server, blockers: g.blockers || [], backupStorages: view?.backup_storages ?? [], job: g.job, machine: g.host_name,
    };
    setMenu({ ...at, title: guestName(g), items: guestMenuItems(ref, (fn, note) => void simple(fn, note), () => changed(), false, powerBusy) });
  };

  const online = data.stats?.nodes?.some((n) => n.status === "online");
  const stateWord = online ? "Online" : data.stats?.nodes?.length ? "Offline" : data.statsError ? "Cannot reach it" : "Unknown";
  const stateTone = online ? "ok" : data.stats?.nodes?.length || data.statsError ? "bad" : "idle";
  const version = view?.version || host.version || "";

  const moreItems = [
    { label: "Restore a backup…", off: !node || !view, run: () => openRestore({ ...ctx, backupStorages: view?.backup_storages ?? [] }) },
    { label: "System image (ISO)…", off: !node, run: () => openIsoDownload(ctx) },
    { label: "Container template…", off: !node, run: () => openApplianceDownload(ctx) },
    null,
    { label: "Refresh", run: () => { changed(); void data.reloadView(); data.refreshStats(); data.reloadHosts(); } },
  ];

  return (
    <div class="px-stack px-server">
      <div class="px-head">
        <h2 class="ph-section">{host.name}</h2>
        <State tone={stateTone}>{stateWord}</State>
        <span class="dk-muted px-cut">{version ? `Version ${version}` : "Version unknown"}</span>
        <div class="px-acts">
          <button type="button" class="dk-btn primary" disabled={!node || !view} onClick={() => openCreateCt(ctx)}>New container</button>
          <button type="button" class="dk-btn" disabled={!node || !view} onClick={() => openCreateVm(ctx)}>New virtual machine</button>
          <button
            type="button"
            class="dk-btn"
            aria-label="More server actions"
            aria-haspopup="menu"
            onClick={(e) => {
              const r = e.currentTarget.getBoundingClientRect();
              setMenu({ x: r.right - 220, y: r.bottom + 4, title: host.name, items: moreItems });
            }}
          >…</button>
        </div>
      </div>
      <PageTabs label="Proxmox sections" tabs={TABS.map(([key, label]) => ({ label, href: `/app${hostPath(hostId, key)}`, on: part === key }))} />
      {say && (
        <p class={say.bad ? "dk-err" : "dk-ok"} role={say.bad ? "alert" : "status"}>
          {say.text} <button type="button" class="dk-link" onClick={() => setSay(null)}>Dismiss</button>
        </p>
      )}
      <JobPanel jobs={data.jobs} onTasks={() => show(hostPath(hostId, "tasks"))} />

      {part === "guests" && (
        <>
          {data.statsError && <p class="px-warn">Live figures did not load: {data.statsError}</p>}
          <NodeFigures stats={data.stats} />
          {many && (
            <div class="px-toolbar">
              <input type="search" placeholder="Find a guest" aria-label="Find a guest" value={find} onInput={(e) => setFind(e.currentTarget.value)} />
              <div class="px-seg" role="group" aria-label="Show guests">
                {(["running", "stopped", "all"] as const).map((k) => (
                  <button key={k} type="button" class={filter === k ? "on" : ""} aria-pressed={filter === k} onClick={() => setFilter(k)}>
                    {k === "running" ? "Running" : k === "stopped" ? "Stopped" : "All"}
                  </button>
                ))}
              </div>
            </div>
          )}
          {data.viewError && !view && (
            <p class="dk-err" role="alert">
              {data.viewError} <button type="button" class="dk-link" onClick={() => void data.reloadView()}>Try again</button>
            </p>
          )}
          {!view && !data.viewError && <p class="dk-muted" role="status">Reading guests…</p>}
          {view && (
            <section class="px-section" aria-label="Guests">
              <div class="px-head">
                <span class="dk-muted">{many ? `${shown.length} of ${rows.length}` : `${rows.length} ${rows.length === 1 ? "guest" : "guests"}`}</span>
              </div>
              {rows.length === 0 && (
                <Nothing
                  title="No guests yet"
                  action={
                    <>
                      <button type="button" class="dk-btn primary" onClick={() => openCreateCt(ctx)}>New container</button>
                      <button type="button" class="dk-btn" onClick={() => openCreateVm(ctx)}>New virtual machine</button>
                    </>
                  }
                >Use the + button to create a container or virtual machine.</Nothing>
              )}
              {rows.length > 0 && shown.length === 0 && <p class="dk-muted">No guest matches that search or filter.</p>}
              {shown.length > 0 && (
                <table
                  class="px-table px-guests"
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      if ((e.target as HTMLElement).closest("button")) return; // the row's own button keeps its key
                      const tr = (e.target as HTMLElement).closest<HTMLElement>("tr[data-row]");
                      const g = tr?.dataset.i !== undefined ? shown[Number(tr.dataset.i)] : undefined;
                      if (g) show(guestPath(hostId, g.kind, g.vmid));
                      return;
                    }
                    moveRows(e);
                  }}
                >
                  <thead>
                    <tr>
                      <th>Guest</th>
                      <th>State</th>
                      <th class="px-c-num px-cpu">CPU</th>
                      <th class="px-c-num px-opt">Memory</th>
                      <th class="px-opt">Address</th>
                      <th>Last backup</th>
                      <th><span class="px-sr">Actions</span></th>
                    </tr>
                  </thead>
                  <tbody>
                    {shown.map((g, i) => {
                      const key = `${g.node}/${g.kind}/${g.vmid}`;
                      const running = g.status === "running";
                      const cpu = g.live && running && g.live.maxcpu ? `${Math.round(g.live.cpu * 1000) / 10}% of ${g.live.maxcpu}` : "—";
                      const mem = g.live && running ? `${bytes(g.live.mem)} of ${bytes(g.live.maxmem)}` : "—";
                      const backup = backupWhen(g);
                      const on = picked === key;
                      return (
                        <tr
                          key={key}
                          data-row
                          data-i={i}
                          class={on ? "on" : ""}
                          tabIndex={(pickedShown ? on : i === 0) ? 0 : -1}
                          aria-selected={on}
                          onClick={() => show(guestPath(hostId, g.kind, g.vmid, "", keep))}
                          onFocus={() => setPicked(key)}
                          onContextMenu={(e) => { e.preventDefault(); openMenu(g, menuPoint(e)); }}
                        >
                          <td title={guestName(g)}>
                            <strong>{guestName(g)}</strong>
                            {g.this_server && <span class="px-tag">Runs OpsDesk</span>}
                            <small>{guestType(g)}</small>
                          </td>
                          <td data-label="State"><State tone={statusTone(g.status)}>{statusWord(g.status)}</State></td>
                          <td class="px-c-num px-cpu" data-label="CPU">{cpu}</td>
                          <td class="px-c-num px-opt" data-label="Memory">{mem}</td>
                          <td class="px-opt" data-label="Address" title={g.host_name || undefined}>{addrOf(g)}</td>
                          <td class={backup === "Never" ? "px-warn" : ""} data-label="Last backup">{backup}</td>
                          <td class="px-rowacts">
                            <button
                              type="button"
                              class="dk-btn"
                              aria-label={`Actions for ${guestName(g)}`}
                              aria-haspopup="menu"
                              onClick={(e) => {
                                e.stopPropagation();
                                const r = e.currentTarget.getBoundingClientRect();
                                openMenu(g, { x: r.right - 220, y: r.bottom + 4 });
                              }}
                            >…</button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
              <p class="dk-muted">Right-click a guest, or use …, for its actions. Backups are kept on Proxmox; deleting a guest does not delete them.</p>
            </section>
          )}
        </>
      )}
      {part === "storage" && <Storage hostId={hostId} node={node} stats={data.stats} statsError={data.statsError} changed={changed} />}
      {part === "tasks" && <TasksScreen hostId={hostId} node={node} />}
      {menu && <Menu at={menu} onClose={() => setMenu(null)} />}
    </div>
  );
}
