// The machines, those that need you first. Arrows move and show, Enter opens, Escape goes back to the summary.
import { useState } from "preact/hooks";
import { MoreHorizontal } from "lucide-preact";
import type { Device } from "../../../src/types";
import { deviceForHost, type OvServer } from "../../../src/views/updates/overview-types";
import { goMachine } from "../../nav";
import { checkAgain, installLinux, installWindows, restartNow } from "./actions";
import { Menu, menuFor, type Item, type MenuAt } from "./ui";
import { count, moveRows, serverPath, show, stateOf, urgency } from "./util";

export function machineItems(s: OvServer, device: Device | undefined): Item[] {
  const id = device?.id ?? s.host_id;
  const items: Item[] = [{ label: "Check again", run: () => checkAgain(s) }];
  if (s.is_windows) {
    const can = s.can_install !== false && !!s.windows_sent && s.updates.some((u) => !u.app_update);
    items.push({ label: "Install security updates…", off: !can || !s.pending.security, run: () => installWindows(s, "security") });
    items.push({ label: "Choose updates…", off: !can, run: () => installWindows(s, "chosen") });
  } else {
    items.push({ label: "Install security updates…", off: !s.packages.some((p) => p.security), run: () => installLinux(s, "security") });
    items.push({ label: "Install all updates…", off: !s.packages.length, run: () => installLinux(s, "all") });
  }
  items.push({ label: "Restart…", off: s.is_windows && !s.windows_sent, run: () => restartNow(s) });
  items.push({ label: "Policy and choices", off: s.is_windows || !device, run: () => show(serverPath(id, true)) });
  if (device) items.push({ label: "Open the machine", run: () => goMachine(device.id) });
  return items;
}

export function MachineList({ servers, devices, selected }: { servers: OvServer[]; devices: Device[]; selected: string }) {
  const [menu, setMenu] = useState<MenuAt | null>(null);
  const [query, setQuery] = useState("");
  const rows = servers
    .filter((s) => s.name.toLowerCase().includes(query.trim().toLowerCase()))
    .sort((a, b) => urgency(b) - urgency(a) || a.name.localeCompare(b.name));
  return (
    <div class="up-list" onKeyDown={(e) => e.key === "Escape" && !menu && show("/updates")}>
      {servers.length > 8 && (
        <input type="search" aria-label="Find a machine" placeholder="Find a machine" value={query} onInput={(e) => setQuery(e.currentTarget.value)} />
      )}
      <div class="up-scroll" onKeyDown={moveRows}>
        <button type="button" data-row data-follow class={`up-row up-rowall${selected ? "" : " on"}`} aria-current={selected ? undefined : "true"} onClick={() => show("/updates")}>
          <span class="up-name">All machines</span>
          <span class="up-state">{count(servers.length, "machine")}</span>
        </button>
        {rows.map((s) => {
          const state = stateOf(s);
          const device = deviceForHost(devices, s.host_id);
          const on = selected === s.host_id;
          const items = machineItems(s, device);
          return (
            <div class="up-rowwrap" key={s.host_id}>
              <button
                type="button"
                data-row
                data-follow
                class={`up-row${on ? " on" : ""}`}
                aria-current={on ? "true" : undefined}
                title={`${s.name}: ${state.text}`}
                onClick={() => show(serverPath(device?.id ?? s.host_id))}
                onContextMenu={menuFor(setMenu, () => machineItems(s, device))}
              >
                <span class={`up-dot ${state.tone}`} aria-hidden="true" />
                <span class="up-name">{s.name}</span>
                <span class={`up-state ${state.tone}`}>{state.text}</span>
              </button>
              <button
                type="button"
                class="up-rowmore touch-more"
                aria-label={`Actions for ${s.name}`}
                aria-haspopup="menu"
                onClick={(e) => {
                  const box = e.currentTarget.getBoundingClientRect();
                  setMenu({ x: box.left, y: box.bottom + 4, items });
                }}
              >
                <MoreHorizontal size={18} aria-hidden="true" />
              </button>
            </div>
          );
        })}
        {!rows.length && <p class="dk-muted">{servers.length ? "No machine by that name." : "No managed machines yet."}</p>}
      </div>
      {menu && <Menu at={menu} close={() => setMenu(null)} />}
    </div>
  );
}
