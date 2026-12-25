// The Overview's servers in 3D: where each one stands and how busy it is, how full its disks are, and the
// quick look that opens when you tap one.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { Scene, Tank, type Floor, type Thing } from "../../scene";
import type { Device, Metric } from "../../types";
import { stateText } from "../state";
import { terminalHref, terminalTarget } from "../terminal";
import { leaveTerminalMark } from "../terminal/mark";
import { toneClass } from "./bits";
import { Drawer } from "./drawer";

/** A managed server as a tower. */
export const tower = (d: Device): Thing => ({
  id: d.id, name: d.name, tone: d.state.tone, on: !["down", "waiting"].includes(d.state.key), tower: true, hub: d.this_server, load: d.metrics?.cpu?.value, mem: d.metrics?.mem?.value,
});

export function Servers3d({ servers, onPick }: { servers: Device[]; onPick: (id: string) => void }) {
  const [home, setHome] = useState<string[] | null>(null);
  useEffect(() => {
    let live = true;
    read<{ nets: { own: boolean; nodes: { device: string }[] }[] }>("home.map").then(
      (r) => live && setHome(r.nets.filter((n) => n.own).flatMap((n) => n.nodes.map((x) => x.device)).filter(Boolean)),
      () => live && setHome([]),
    );
    return () => void (live = false);
  }, []);
  if (!home) return <div class="scene" />;
  const at = servers.filter((d) => d.this_server || home.includes(d.id)), rest = servers.filter((d) => !at.includes(d));
  const floors: Floor[] = home.length ? [{ key: "home", label: "At home", things: at.map(tower) }, { key: "away", label: "Elsewhere", things: rest.map(tower) }] : [{ key: "all", label: "On your VPN", things: servers.map(tower) }];
  return <Scene floors={floors} onPick={onPick} label="Your servers and how they are connected" />;
}

export function Tanks({ servers, onPick }: { servers: Device[]; onPick: (id: string) => void }) {
  return (
    <ul class="tanks">
      {servers.map((d) => d.metrics?.disk && (
        <li key={d.id}>
          <button type="button" class="tank" onClick={() => onPick(d.id)}>
            <Tank id={d.id} pct={d.metrics.disk.value} tone={d.metrics.disk.tone} />
            <strong>{d.name}</strong>
            <small class="num">{d.metrics.disk.label}</small>
          </button>
        </li>
      ))}
    </ul>
  );
}

function Line({ name, m }: { name: string; m: Metric | undefined }) {
  if (!m) return null;
  return (
    <span class={`m num ${toneClass(m.tone)}`}>
      <span class="s">{name}</span>
      <i><svg viewBox="0 0 100 5" preserveAspectRatio="none" aria-hidden="true"><rect class="mf" x="0" y="0" width={Math.max(0, Math.min(100, m.value))} height="5" /></svg></i>
      <span class="r">{m.label}</span>
    </span>
  );
}

export function ServerSheet({ d, onClose }: { d: Device | undefined; onClose: () => void }) {
  return (
    <Drawer open={!!d} title={d?.name ?? ""} sub={d ? stateText(d) || d.state.label : ""} onClose={onClose}>
      {d && (
        <>
          <div class="sheet-meters">
            <Line name="Processor" m={d.metrics?.cpu} />
            <Line name="Memory" m={d.metrics?.mem} />
            <Line name="Disk" m={d.metrics?.disk} />
          </div>
          <div>
            <div class="fact"><span>Address</span><span class="num">{d.address || d.vpn?.ip || "this server"}</span></div>
            <div class="fact"><span>Updates</span><span>{d.updates?.pending ? `${d.updates.pending} waiting${d.updates.reboot ? ", needs a reboot" : ""}` : "Up to date"}</span></div>
          </div>
          <div class="drawer-actions">
            <a class="btn" href={`/app/devices/${encodeURIComponent(d.id)}`}>Open</a>
            {d.host_id && d.host_id !== "local" &&<a class="btn secondary" href={terminalHref(d.host_id)} target={terminalTarget} onClick={() => leaveTerminalMark(d.host_id)}>Terminal</a>}
          </div>
        </>
      )}
    </Drawer>
  );
}
