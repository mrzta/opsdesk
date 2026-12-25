// The device table: one group per network, then everything on the VPN, with a row menu.
import { Fragment } from "preact";
import { useState } from "preact/hooks";
import { Lock, Router } from "lucide-preact";
import { ago } from "../../../src/format";
import { toneClass } from "../../pieces";
import { awayKey, canForget, canWake, clock, kindName, plural, type Away, type Net, type Node } from "./data";
import { RowMenu, type MenuItem } from "./menu";
import { TypeIcon } from "./parts";

type Props = {
  nets: Net[];
  away: Away[];
  sel: string;
  busy: boolean;
  phone: boolean;
  onSel: (id: string) => void;
  onOpen: (id: string) => void;
  onWake: (n: Node) => void;
  onForget: (n: Node) => void;
  onNet: (net: Net, enabled: boolean) => void;
};

type MenuAt = { x: number; y: number; title: string; items: MenuItem[] };

export function MapTable({ nets, away, sel, busy, phone, onSel, onOpen, onWake, onForget, onNet }: Props) {
  const [menu, setMenu] = useState<MenuAt | null>(null);
  const servers = away.filter((a) => a.server);
  const others = away.filter((a) => !a.server);
  const openAt = (x: number, y: number, title: string, items: MenuItem[]) => setMenu({ x, y, title, items });

  const nodeItems = (n: Node): MenuItem[] => [
    { label: "Show details", run: () => onSel(n.id) },
    ...(n.device ? [{ label: "Open its page", run: () => onOpen(n.device) }] : []),
    ...(canWake(n) ? [{ label: "Wake", run: () => onWake(n) }] : []),
    ...(canForget(n) ? [{ label: "Forget", danger: true, run: () => onForget(n) }] : []),
  ];
  const awayItems = (a: Away): MenuItem[] => [
    { label: "Show details", run: () => onSel(awayKey(a.id)) },
    { label: "Open its page", run: () => onOpen(a.id) },
  ];

  function move(e: KeyboardEvent) {
    if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) return;
    e.preventDefault();
    const table = (e.currentTarget as HTMLElement).closest("table");
    const rows = [...(table?.querySelectorAll<HTMLElement>("tr[data-row]") ?? [])];
    const at = rows.indexOf(e.currentTarget as HTMLElement);
    const to = e.key === "ArrowDown" ? at + 1 : e.key === "ArrowUp" ? at - 1 : e.key === "Home" ? 0 : rows.length - 1;
    rows[Math.max(0, Math.min(rows.length - 1, to))]?.focus();
  }

  function key(e: KeyboardEvent, title: string, items: MenuItem[], open: string) {
    if (e.key === "Enter") {
      e.preventDefault();
      if (open) onOpen(open);
    } else if (e.key === "Escape") {
      e.preventDefault();
      onSel("");
    } else if (e.key === "Delete") {
      const del = items.find((i) => i.danger);
      if (del) {
        e.preventDefault();
        del.run();
      }
    } else if (e.key === "ContextMenu" || (e.shiftKey && e.key === "F10")) {
      e.preventDefault();
      const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
      openAt(r.left + 24, r.bottom, title, items);
    } else {
      move(e);
    }
  }

  const rowProps = (id: string) => ({
    "data-row": true,
    "data-mprow": id,
    tabIndex: sel === id ? 0 : -1,
    "aria-selected": sel === id,
    class: sel === id ? "on" : "",
    onClick: () => onSel(id),
    onFocus: () => onSel(id),
  });

  const awayRow = (a: Away) => {
    const id = awayKey(a.id);
    const items = awayItems(a);
    return (
      <tr
        key={id}
        {...rowProps(id)}
        onDblClick={() => onOpen(a.id)}
        onContextMenu={(e) => {
          e.preventDefault();
          onSel(id);
          openAt(e.clientX, e.clientY, a.name, items);
        }}
        onKeyDown={(e) => key(e, a.name, items, a.id)}
      >
        <td>
          <span class="mp-namecell">
            <span class={`dk-dot ${toneClass(a.state.tone)}`} aria-hidden="true" />
            <span class="mp-ticon"><TypeIcon type={a.type} role={a.here ? "opsdesk" : ""} /></span>
            <span class="mp-cut">{a.name}</span>
            {phone && <small class="mp-kind">{kindName(a.type)}</small>}
            {phone && <button type="button" class="mp-touch-actions" aria-label={`Actions for ${a.name}`} onClick={(e) => { e.stopPropagation(); const r = e.currentTarget.getBoundingClientRect(); openAt(r.left, r.bottom, a.name, items); }}>Actions</button>}
          </span>
        </td>
        <td class="mp-c-type">{kindName(a.type)}</td>
        <td class="mp-c-ip">{a.address || "On the VPN"}</td>
        <td class="mp-seen">{a.online ? "Online" : a.last_seen ? ago(a.last_seen) : "Not seen"}</td>
      </tr>
    );
  };

  return (
    <div class="mp-tablewrap">
      <table class="mp-table">
        <thead>
          <tr>
            <th>Device</th>
            <th class="mp-c-type">What it is</th>
            <th class="mp-c-ip">Address</th>
            <th class="mp-c-seen">State</th>
          </tr>
        </thead>
        <tbody>
          {nets.map((net) => {
            const router = net.nodes.find((n) => n.role === "router");
            const online = net.nodes.filter((n) => n.online).length;
            return (
              <Fragment key={net.id}>
                <tr class="mp-netrow">
                  <th colSpan={4}>
                    <div class="mp-nethead">
                      <Router size={18} strokeWidth={1.75} aria-hidden="true" />
                      <span class="mp-netname">{net.own ? "At home" : `Behind ${net.via.join(" and ")}`}</span>
                      <span class="mp-muted">{net.cidr}{net.enabled && `, ${online} of ${net.nodes.length} online`}</span>
                      <span class="mp-netacts">
                        {router && <button type="button" class="dk-btn mp-mini" onClick={() => onSel(router.id)}>Router</button>}
                        {!net.enabled ? (
                          <button type="button" class="dk-btn mp-mini" disabled={busy} onClick={() => onNet(net, true)}>Look here too</button>
                        ) : !net.own ? (
                          <button type="button" class="dk-btn mp-mini" disabled={busy} onClick={() => onNet(net, false)}>Stop looking</button>
                        ) : null}
                      </span>
                    </div>
                    {net.error && <p class="mp-netnote mp-warn">Can't look now: {net.error}.</p>}
                    {net.enabled && net.learning_until > 0 && (
                      <p class="mp-netnote">Learning what is yours until {clock(net.learning_until)}. After that, you hear about anything new.</p>
                    )}
                    {!net.enabled && (
                      <p class="mp-netnote">Only your servers here are known. OpsDesk can look for the rest through {net.via[0]}.</p>
                    )}
                  </th>
                </tr>
                {[...net.nodes].sort((a, b) => Number(!a.known) - Number(!b.known)).map((n) => {
                  const items = nodeItems(n);
                  return (
                    <tr
                      key={n.id}
                      {...rowProps(n.id)}
                      onDblClick={() => n.device && onOpen(n.device)}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        onSel(n.id);
                        openAt(e.clientX, e.clientY, n.name, items);
                      }}
                      onKeyDown={(e) => key(e, n.name, items, n.device)}
                    >
                      <td>
                        <span class="mp-namecell">
                          <span class={`dk-dot ${toneClass(n.online ? "ok" : "idle")}`} aria-hidden="true" />
                          <span class="mp-ticon"><TypeIcon type={n.type} role={n.role} /></span>
                          <span class="mp-cut">{n.name}</span>
                          {phone && <small class="mp-kind">{kindName(n.type)}</small>}
                          {n.vpn === "on" && <Lock class="mp-lock" size={13} aria-label="On the VPN" />}
                          {!n.known && <span class="mp-tag">New</span>}
                          {phone && <button type="button" class="mp-touch-actions" aria-label={`Actions for ${n.name}`} onClick={(e) => { e.stopPropagation(); const r = e.currentTarget.getBoundingClientRect(); openAt(r.left, r.bottom, n.name, items); }}>Actions</button>}
                        </span>
                      </td>
                      <td class="mp-c-type">{kindName(n.type)}</td>
                      <td class="mp-c-ip">{n.ip}</td>
                      <td class="mp-seen">{n.online ? "Online" : n.last_seen ? ago(n.last_seen) : "Not seen"}</td>
                    </tr>
                  );
                })}
              </Fragment>
            );
          })}
          {servers.length > 0 && (
            <Fragment>
              <tr class="mp-netrow">
                <th colSpan={4}>
                  <div class="mp-nethead">
                    <Lock size={18} strokeWidth={1.75} aria-hidden="true" />
                    <span class="mp-netname">Servers elsewhere</span>
                    <span class="mp-muted">Connected through the VPN</span>
                  </div>
                </th>
              </tr>
              {servers.map(awayRow)}
            </Fragment>
          )}
          {others.length > 0 && (
            <Fragment>
              <tr class="mp-netrow">
                <th colSpan={4}>
                  <div class="mp-nethead">
                    <Lock size={18} strokeWidth={1.75} aria-hidden="true" />
                    <span class="mp-netname">Away from home</span>
                    <span class="mp-muted">{plural(others.filter((o) => o.online).length, "device")} on the VPN now</span>
                  </div>
                </th>
              </tr>
              {others.map(awayRow)}
            </Fragment>
          )}
        </tbody>
      </table>
      {menu && <RowMenu x={menu.x} y={menu.y} title={menu.title} items={menu.items} onClose={() => setMenu(null)} />}
    </div>
  );
}
