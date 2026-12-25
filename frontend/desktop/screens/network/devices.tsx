// Who is connected right now (every device is on the Devices page): one dense table, the exit chosen from the row, the chosen device's details below.
import { useState } from "preact/hooks";
import { ago } from "../../../src/format";
import { load } from "../../../src/store";
import type { Device } from "../../../src/types";
import { openVpnSection, useThisPhone } from "../../bridge";
import { goMachine, openPage } from "../../nav";
import { toneClass } from "../../pieces";
import { exitNote, fallbackNote, route, setExit, setFallback, type Links } from "./data";
import { Failed, Menu, menuPoint, moveRow, type Act, type MenuAt } from "./parts";
import { copyText } from "../../../src/crash";
import { deviceLabel } from "../../../src/device-groups";
import { vpnPeerState, vpnSeenText } from "../../../src/vpn-state";

const openVpn = (d: Device) => openPage(`/devices/${encodeURIComponent(d.id)}/vpn`);

type Props = { devices: Device[]; loaded: boolean; error: string; links: Links | null; act: Act };

export function Devices({ devices, loaded, error, links, act }: Props) {
  const [picked, setPicked] = useState("");
  const [menu, setMenu] = useState<MenuAt | null>(null);
  const exits = links?.nodes.filter((n) => n.exit) ?? [];
  const phone = useThisPhone(); // this device in the Android app: first in the list
  const rank = (d: Device) => (phone && d.vpn!.name === phone ? -1 : links && route(links, d.vpn!.name).bad ? 0 : d.vpn!.online ? 1 : d.vpn!.handshake ? 2 : d.vpn!.enabled ? 3 : 4);
  const rows = devices.filter((d) => d.vpn).sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
  const current = rows.find((d) => d.id === picked) ?? rows[0];

  if (error) return <Failed message={error} retry={() => void load()} />;
  const onlineCount = rows.filter((d) => d.vpn?.online).length;
  const all = <button type="button" class="dk-link" onClick={() => openPage("/devices")}>All devices</button>;
  if (!rows.length) {
    if (!loaded) return <p class="dk-muted" role="status">Loading devices…</p>;
    return (
      <div class="dk-part">
        <p class="dk-muted">No devices on the VPN yet.</p>
        <button type="button" class="dk-btn primary" onClick={() => openPage("/add")}>Add a device</button>
      </div>
    );
  }

  const choose = (name: string, node: string) => void act.run(() => setExit(name, node), (r) => exitNote(name, node, r.new_config));
  const ifDown = (name: string, node: string, home: boolean) => void act.run(() => setFallback(name, node, home), () => fallbackNote(name, node, home));
  const canChoose = (name: string) => !!links?.devices.some((d) => d.name === name) && (exits.length > 0 || !!links.exits[name]);

  function openMenu(e: MouseEvent, d: Device) {
    e.preventDefault();
    setPicked(d.id);
    const name = d.vpn!.name;
    const at = links?.exits[name] ?? "";
    const home = !!links?.fallback.includes(name);
    const here = !!phone && name === phone;
    setMenu({
      ...menuPoint(e),
      title: d.name,
      items: [
        { label: "Open device", run: () => goMachine(d.id) },
        { label: "Copy address", run: () => void copyText(d.vpn!.ip) },
        ...(here ? [{ label: "Change this phone's exit node", run: openVpnSection }] : []),
        ...(canChoose(name) && !here
          ? [
              { label: "No exit node", on: !at, off: act.busy, run: () => choose(name, "") },
              ...exits.map((n) => ({ label: `Exit through ${n.name}`, on: at === n.name, off: act.busy, run: () => choose(name, n.name) })),
            ]
          : []),
        ...(at
          ? [
              { label: `If ${at} stops: block its internet`, on: !home, off: act.busy, run: () => ifDown(name, at, false) },
              { label: `If ${at} stops: use this server`, on: home, off: act.busy, run: () => ifDown(name, at, true) },
            ]
          : []),
      ],
    });
  }

  return (
    <>
      <table class="nt-table nt-t-devices">
        <thead>
          <tr>
            <th>Device</th>
            <th class="nt-c-ip">Address</th>
            <th class="nt-wide nt-state-col">State</th>
            <th class="nt-c-seen">Last seen</th>
            <th class="nt-wide nt-endpoint">Connects from</th>
            <th class="nt-c-exit">Exit node</th>
            <th class="nt-c-qr"><span class="dk-sr">QR code</span></th>
          </tr>
        </thead>
        <tbody>
          {rows.map((d, i) => {
            const v = d.vpn!;
            const st = vpnPeerState(v);
            const r = links ? route(links, v.name) : null;
            const here = !!phone && v.name === phone;
            return (
              <tr
                key={d.id}
                data-row
                class={current?.id === d.id ? "on" : ""}
                tabIndex={current?.id === d.id ? 0 : -1}
                aria-selected={current?.id === d.id}
                onClick={() => setPicked(d.id)}
                onDblClick={() => openVpn(d)}
                onFocus={() => setPicked(d.id)}
                onContextMenu={(e) => openMenu(e, d)}
                onKeyDown={(e) => {
                  if (e.target !== e.currentTarget) return; // the row's own select keeps its keys
                  if (e.key === "Enter") openVpn(d);
                  else moveRow(e, i, rows.length);
                }}
              >
                <td title={`${d.name}: ${st.label}`}>
                  <span class={`nt-dot ${toneClass(st.tone)}`} aria-hidden="true" />
                  <button type="button" class="dk-link" onClick={(e) => (e.stopPropagation(), openVpn(d))} onDblClick={(e) => e.stopPropagation()}>{deviceLabel(d, devices)}</button>
                  {here && <span class="nt-thisphone">This phone</span>}
                </td>
                <td data-label="Address">{v.ip}</td>
                <td data-label="State" class="nt-wide nt-state-col">{st.label}</td>
                <td data-label="Last seen">{v.online ? "Connected" : v.handshake ? ago(v.handshake) : "Never"}</td>
                <td data-label="Connects from" class="nt-wide nt-endpoint" title={v.endpoint}>{v.endpoint || "—"}</td>
                <td data-label="Exit node" title={r ? [r.text, r.dns?.text].filter(Boolean).join(". ") : undefined}>
                  {here ? (
                    <ThisExit at={r?.at ?? ""} bad={!!r?.bad} known={!!r} />
                  ) : r && canChoose(v.name) ? (
                    <select
                      class={r.bad ? "bad" : r.dns && !r.dns.ok ? "warn" : ""}
                      aria-label={`Exit node for ${d.name}`}
                      value={r.at}
                      disabled={act.busy}
                      onClick={(e) => e.stopPropagation()}
                      onDblClick={(e) => e.stopPropagation()}
                      onChange={(e) => choose(v.name, e.currentTarget.value)}
                    >
                      <option value="">No exit node</option>
                      {r.at && !exits.some((n) => n.name === r.at) && <option value={r.at}>{r.at} (gone)</option>}
                      {exits.map((n) => <option key={n.name} value={n.name}>{n.lost ? `${n.name} (not answering)` : n.name}</option>)}
                    </select>
                  ) : (
                    <span class="dk-muted">—</span>
                  )}
                </td>
                <td data-label="QR code">
                  <button type="button" class="dk-link" aria-label={`QR code for ${d.name}`} onClick={(e) => (e.stopPropagation(), openVpn(d))} onDblClick={(e) => e.stopPropagation()}>QR code</button>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <p class="dk-muted">{onlineCount === 0 && "Nothing is connected right now. "}{all}</p>
      {current && <Detail device={current} all={devices} links={links} busy={act.busy} ifDown={ifDown} />}
      {menu && <Menu at={menu} onClose={() => setMenu(null)} />}
    </>
  );
}

/** The exit node of the phone this app runs on. The app's own page changes it: that one also loads the new settings
 * and connects again, which this page can't. */
function ThisExit({ at, bad, known }: { at: string; bad: boolean; known: boolean }) {
  return (
    <button
      type="button"
      class="nt-thisexit"
      data-stay
      aria-label={`Exit node of this phone: ${at || (known ? "none" : "not known")}. Change it`}
      onClick={(e) => (e.stopPropagation(), openVpnSection())}
    >
      <span class={bad ? "bad" : ""}>{at || (known ? "No exit node" : "Exit node")}</span>
      <span class="dk-muted">Change</span>
    </button>
  );
}

type DetailProps = { device: Device; all: Device[]; links: Links | null; busy: boolean; ifDown: (name: string, node: string, home: boolean) => void };

function Detail({ device, all, links, busy, ifDown }: DetailProps) {
  const v = device.vpn!;
  const st = vpnPeerState(v);
  const [copied, setCopied] = useState(false);
  const r = links?.devices.some((d) => d.name === v.name) ? route(links, v.name) : null;
  return (
    <section class="nt-detail" aria-label={`About ${device.name}`}>
      <div class="nt-head">
        <h2 class="ph-section">{deviceLabel(device, all)}</h2>
        <span class={toneClass(st.tone)}>{st.label}</span>
        <button
          type="button"
          class="dk-btn touch-only nt-end"
          onClick={() => void copyText(v.ip).then((ok) => {
            if (!ok) return;
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          })}
        >
          {copied ? "Copied" : "Copy address"}
        </button>
        <button type="button" class="dk-btn" onClick={() => goMachine(device.id)}>Open device</button>
      </div>
      <p class="dk-muted">
        {v.ip}, {vpnSeenText(v).toLowerCase()}
        {v.endpoint && `, connects from ${v.endpoint}`}
      </p>
      {r && <p class={r.bad ? "dk-err" : "dk-muted"}>{r.text}</p>}
      {r?.dns && <p class={r.dns.ok ? "dk-muted" : "dk-err"}>{r.dns.text}</p>}
      {r?.at && (
        <label class="nt-inline">
          <span>If {r.at} stops answering</span>
          <select value={links!.fallback.includes(v.name) ? "home" : "block"} disabled={busy} onChange={(e) => ifDown(v.name, r.at, e.currentTarget.value === "home")}>
            <option value="block">Block its internet</option>
            <option value="home">Use this server's internet</option>
          </select>
        </label>
      )}
    </section>
  );
}
