// The left side: every Proxmox server and its guests as one tree, running first, collapsible.
import { useEffect, useRef, useState } from "preact/hooks";
import { navigate } from "../../router";
import {
  guestName, guestPath, hostPath, nodeOf, show, sortGuests, summariesWithLive,
  type GuestRow, type PveHost, type PveStats, type Part, type PveView,
} from "./data";
import { guestMenuItems } from "./guest-actions";
import { openCreateCt, openCreateVm } from "./create";
import { Menu, menuPoint, moveRows, type MenuAt } from "./menu";
import { Nothing } from "./bits";
import { failText } from "../../crash";

type Props = {
  hosts: PveHost[] | null;
  loaded: boolean;
  error: string;
  reload: () => void;
  views: Record<string, PveView>;
  selectedHost: string;
  selectedGuest: string;
  part: Part;
  stats: PveStats | null;
  changed: () => void;
};

export function Tree({ hosts, loaded, error, reload, views, selectedHost, selectedGuest, part, stats, changed }: Props) {
  const [closed, setClosed] = useState<string[]>([]);
  const [say, setSay] = useState<{ text: string; bad?: boolean } | null>(null);
  const [menu, setMenu] = useState<MenuAt | null>(null);
  const [focusKey, setFocusKey] = useState("");
  const [powerBusy, setPowerBusy] = useState(false);
  const powerLock = useRef(false);
  const tree = useRef<HTMLDivElement>(null);
  useEffect(() => {
    tree.current?.querySelector<HTMLElement>('[aria-current="true"]')?.scrollIntoView({ block: "nearest" });
  }, [selectedGuest, selectedHost]);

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

  const toggle = (hostId: string) =>
    setClosed((all) => (all.includes(hostId) ? all.filter((x) => x !== hostId) : [...all, hostId]));

  const sorted = [...(hosts ?? [])].sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
  const rows: { key: string; host: PveHost; guest: GuestRow | null }[] = [];
  for (const h of sorted) {
    rows.push({ key: `h:${h.host_id}`, host: h, guest: null });
    if (closed.includes(h.host_id)) continue;
    const view = views[h.host_id];
    const guests = sortGuests(summariesWithLive(view, h.host_id === selectedHost ? stats : null));
    for (const g of guests) rows.push({ key: `g:${h.host_id}:${g.kind}:${g.vmid}`, host: h, guest: g });
  }
  const firstKey = rows[0]?.key ?? "";

  function openGuestMenu(h: PveHost, g: GuestRow, at: { x: number; y: number }) {
    const view = views[h.host_id];
    const ref = {
      hostId: h.host_id, hostName: h.name, node: g.node, kind: g.kind, vmid: g.vmid, name: guestName(g),
      status: g.status, thisServer: g.this_server, blockers: g.blockers || [],
      backupStorages: view?.backup_storages ?? [], job: g.job, machine: g.host_name,
    };
    setMenu({ ...at, title: guestName(g), items: guestMenuItems(ref, (fn, note) => void simple(fn, note), changed, false, powerBusy) });
  }

  function openHostMenu(h: PveHost, at: { x: number; y: number }) {
    const node = nodeOf(h.host_id === selectedHost ? stats : null, views[h.host_id] ?? null);
    const ctx = { hostId: h.host_id, hostName: h.name, node, onDone: changed };
    setMenu({
      ...at,
      title: h.name,
      items: [
        { label: "Open server", run: () => show(hostPath(h.host_id, part)) },
        { label: "Storage", run: () => show(hostPath(h.host_id, "storage")) },
        { label: "Tasks", run: () => show(hostPath(h.host_id, "tasks")) },
        null,
        { label: "New container…", off: !node, run: () => openCreateCt(ctx) },
        { label: "New virtual machine…", off: !node, run: () => openCreateVm(ctx) },
        null,
        { label: "Refresh", run: () => (changed(), reload()) },
      ],
    });
  }

  return (
    <div class="px-treebox">
      {say && (
        <p class={say.bad ? "dk-err" : "dk-ok"} role={say.bad ? "alert" : "status"}>
          {say.text} <button type="button" class="dk-link" onClick={() => setSay(null)}>Dismiss</button>
        </p>
      )}
      {error ? (
        <p class="dk-err" role="alert">
          {error} <button type="button" class="dk-link" onClick={reload}>Try again</button>
        </p>
      ) : !loaded ? (
        <p class="dk-muted" role="status">Loading…</p>
      ) : !hosts?.length ? (
        <Nothing title="No Proxmox host yet" action={<button type="button" class="dk-btn" onClick={() => navigate("/add")}>Add a device</button>}>
          Add a Proxmox server and its virtual machines, containers, storage and tasks appear here.
        </Nothing>
      ) : (
        <div
          class="px-tree"
          role="tree"
          aria-label="Proxmox servers and guests"
          tabIndex={-1}
          ref={tree}
          onKeyDown={(e) => {
            if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
              const host = (e.target as HTMLElement).closest<HTMLElement>("[data-host]");
              if (host?.dataset.host) {
                e.preventDefault();
                toggle(host.dataset.host);
              }
              return;
            }
            if (e.key === "Escape") {
              setFocusKey("");
              (e.currentTarget as HTMLElement).focus();
              return;
            }
            moveRows(e);
          }}
        >
          {rows.map((r) => {
            const tabStop = focusKey
              ? focusKey === r.key
              : selectedGuest
                ? r.key === `g:${selectedGuest}`
                : selectedHost
                  ? r.key === `h:${selectedHost}`
                  : r.key === firstKey;
            if (!r.guest) {
              const h = r.host;
              const view = views[h.host_id];
              const guests = summariesWithLive(view, h.host_id === selectedHost ? stats : null);
              const running = guests.filter((g) => g.status === "running").length;
              const nodeState = h.host_id === selectedHost ? stats?.nodes?.[0]?.status : view?.stats?.nodes?.[0]?.status;
              const tone = nodeState === "online" ? "good" : nodeState ? "bad" : "idle";
              const open = !closed.includes(h.host_id);
              return (
                <div class="px-host" key={r.key} role="none">
                  <button type="button" class="px-twisty" aria-label={open ? `Hide guests of ${h.name}` : `Show guests of ${h.name}`} aria-expanded={open} tabIndex={-1} onClick={() => toggle(h.host_id)}>
                    {open ? "▾" : "▸"}
                  </button>
                  <button
                    type="button"
                    data-row
                    data-host={h.host_id}
                    role="treeitem"
                    aria-level={1}
                    aria-expanded={open}
                    tabIndex={tabStop ? 0 : -1}
                    class={`px-row px-hostrow${selectedHost === h.host_id && !selectedGuest ? " on" : ""}`}
                    aria-current={selectedHost === h.host_id && !selectedGuest ? "true" : undefined}
                    onClick={() => show(hostPath(h.host_id, part))}
                    onFocus={() => setFocusKey(r.key)}
                    onContextMenu={(e) => { e.preventDefault(); openHostMenu(h, menuPoint(e)); }}
                    onKeyDown={(e) => {
                      if (e.key === "ContextMenu" || (e.shiftKey && e.key === "F10")) {
                        e.preventDefault();
                        openHostMenu(h, menuPoint(e));
                      }
                    }}
                  >
                    <span class={`dk-dot ${tone}`} aria-hidden="true" />
                    <span class="px-cut px-name">{h.name}</span>
                    <span class="px-count">{view ? `${running}/${guests.length}` : `${h.running}/${h.guests}`}</span>
                  </button>
                </div>
              );
            }
            const g = r.guest;
            const key = `g:${r.host.host_id}:${g.kind}:${g.vmid}`;
            const on = selectedGuest === `${r.host.host_id}:${g.kind}:${g.vmid}`;
            const tone = g.status === "running" ? "good" : g.status === "suspended" ? "warn" : "idle";
            return (
              <button
                key={key}
                type="button"
                data-row
                role="treeitem"
                aria-level={2}
                tabIndex={tabStop ? 0 : -1}
                class={`px-row px-guestrow${on ? " on" : ""}`}
                aria-current={on ? "true" : undefined}
                title={`${guestName(g)}: ${g.status}`}
                onClick={() => show(guestPath(r.host.host_id, g.kind, g.vmid, "", ""))}
                onFocus={() => setFocusKey(key)}
                onContextMenu={(e) => { e.preventDefault(); openGuestMenu(r.host, g, menuPoint(e)); }}
                onKeyDown={(e) => {
                  if (e.key === "ContextMenu" || (e.shiftKey && e.key === "F10")) {
                    e.preventDefault();
                    openGuestMenu(r.host, g, menuPoint(e));
                  }
                }}
              >
                <span class={`px-kind ${g.kind === "qemu" ? "px-vm" : ""}`} aria-hidden="true">{g.kind === "qemu" ? "VM" : "CT"}</span>
                <span class="px-cut px-name">{guestName(g)}</span>
                <span class={`dk-dot ${tone}`} aria-hidden="true" />
              </button>
            );
          })}
        </div>
      )}
      {menu && <Menu at={menu} onClose={() => setMenu(null)} />}
    </div>
  );
}
