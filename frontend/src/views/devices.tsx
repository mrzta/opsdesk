// Devices: phones, laptops and servers in one list (Clients and Machines merged).
import { byGroup, DEVICE_GROUPS, deviceGroup, deviceLabel, shortUpdates } from "../device-groups";
import { DeviceAvatar } from "../icons";
import { useState } from "preact/hooks";
import { read, saveText } from "../api";
import { ago, rate } from "../format";
import { useClientRate } from "../device-store";
import { useDevices, useTick } from "../store";
import { isWindowsPc, type Device, type Metric } from "../types";
import { BulkBar } from "./bulk";
import { needsAttention, useDevicesHead } from "./devices-tabs";
import { PageHead } from "../page-head";
import { Meter, StatePill, stateText } from "./state";
import { failText } from "../crash";
import "./device.css";

const FILTERS: { key: string; label: string; test: (d: Device) => boolean }[] = [
  { key: "all", label: "All", test: () => true },
  { key: "attention", label: "Needs attention", test: needsAttention },
  { key: "managed", label: "PCs & servers", test: (d) => d.managed },
  { key: "vpn", label: "Phones & laptops", test: (d) => !d.managed },
];

function summary(d: Device): string {
  const parts: string[] = [];
  if (d.this_server) parts.push("This server");
  if (isWindowsPc(d)) parts.push("Windows PC");
  if (d.vpn) parts.push(d.vpn.ip);
  if (d.metrics) parts.push(`CPU ${d.metrics.cpu.label} · RAM ${d.metrics.mem.label} · disk ${d.metrics.disk.label}`);
  if (d.updates?.pending) parts.push(`${d.updates.pending} update${d.updates.pending === 1 ? "" : "s"}${d.updates.security ? ` (${d.updates.security} security)` : ""}`);
  if (d.updates?.reboot) parts.push("reboot needed");
  return parts.join(" · ");
}

function Usage({ label, m }: { label: string; m: Metric }) {
  return (
    <span class={`usage tone-${m.tone}`}>
      <span class="usage-label">{label}</span>
      <strong class="usage-value">{m.label}</strong>
      <Meter pct={m.value} />
    </span>
  );
}

function DeviceRow({ d, all }: { d: Device; all: Device[] }) {
  const speeds = useClientRate(d.vpn?.name ?? "");
  const kind = d.this_server ? "This server" : d.managed ? (isWindowsPc(d) ? "Windows PC" : d.type === "server" ? "Server" : "Managed machine") : `${d.type ? d.type[0].toUpperCase() + d.type.slice(1) : "Device"}, VPN only`;
  const current = d.state.key !== "down" && d.state.key !== "stale";
  const wrong = d.state.tone === "bad" || d.state.tone === "warn" || (d.managed && !d.metrics);
  const why = wrong ? stateText(d) : "";
  const seen = d.vpn?.handshake ? (Date.now() / 1000 - d.vpn.handshake < 180 ? "Online" : `Seen ${ago(d.vpn.handshake)}`) : d.vpn ? "Never connected" : d.state.tone === "ok" ? "Online" : "";
  const updates = d.updates ? shortUpdates(d.updates) : "";
  const traffic = speeds && (speeds[0] > 0 || speeds[1] > 0) ? `${rate(speeds[0])} down, ${rate(speeds[1])} up` : "";
  return (
    <li class={`device-row device-tone-${d.state.tone}`}>
      <a class="device-row-main" href={`/app/devices/${encodeURIComponent(d.id)}`}>
        <DeviceAvatar d={d} />
        <span class="device-who">
          <strong>{deviceLabel(d, all)}</strong>
          <span class="device-sub">{[kind, d.vpn?.ip || d.address].filter(Boolean).join(" · ")}</span>
          {why && <span class="device-why">{why}</span>}
        </span>
      </a>
      <span class="device-usage">
        {d.metrics && current && <><Usage label="CPU" m={d.metrics.cpu} /><Usage label="RAM" m={d.metrics.mem} /><Usage label="Disk" m={d.metrics.disk} /></>}
      </span>
      <span class="device-updates">
        {updates && <span class={d.updates?.security || d.updates?.reboot ? "due" : ""}>{updates}</span>}
        <span>{traffic || seen}</span>
      </span>
      <StatePill d={d} />
    </li>
  );
}

export function DevicesView() {
  const { devices, loaded, error } = useDevices();
  const [filter, setFilter] = useState("all");
  const [q, setQ] = useState("");
  const [selecting, setSelecting] = useState(false);
  const [picked, setPicked] = useState<string[]>([]);
  const [csvErr, setCsvErr] = useState("");
  async function exportCsv() {
    setCsvErr("");
    try {
      saveText("opsdesk-devices.csv", (await read<{ csv_text: string }>("clients.export_csv")).csv_text);
    } catch (e) {
      setCsvErr(failText(e));
    }
  }
  useTick(15);
  const f = FILTERS.find((x) => x.key === filter) ?? FILTERS[0];
  const needle = q.trim().toLowerCase();
  const rows = devices.filter((d) => f.test(d) && (!needle || `${d.name} ${d.vpn?.ip ?? ""} ${d.address}`.toLowerCase().includes(needle)));
  const sorted = [...rows].sort(byGroup);
  const head = useDevicesHead("list");
  return (
    <div class="board devices-page">
      <PageHead
        {...head}
        actions={devices.some((d) => d.vpn) && (
          <>
            <button type="button" class="bt" aria-pressed={selecting} onClick={() => (setSelecting(!selecting), setPicked([]))}>{selecting ? "Done" : "Select"}</button>
            <button type="button" class="bt" onClick={() => void exportCsv()}>Export CSV</button>
          </>
        )}
      />
      <div class="top-r devices-find">
        <div class="mseg" role="group" aria-label="Show">
          {FILTERS.map((x) => (
            <button type="button" aria-pressed={x.key === filter} onClick={() => setFilter(x.key)}>
              {x.label} <span class="num">{devices.filter(x.test).length}</span>
            </button>
          ))}
        </div>
        <input class="search" type="search" id="deviceSearch" placeholder="Find a device" aria-label="Find a device" value={q} onInput={(e) => setQ((e.target as HTMLInputElement).value)} />
      </div>
      {(error || csvErr) && <p class="error" role="alert">{error || csvErr}</p>}
      {!loaded && !error && <p class="devices-loading" role="status">Loading devices…</p>}
      {loaded && !rows.length && (
        <div class="empty">
          <p>{devices.length ? "Nothing matches." : "No devices yet."}</p>
          {!devices.length && <a class="btn" href="/app/add">Add your first device</a>}
        </div>
      )}
      {selecting && <BulkBar names={picked} clear={() => setPicked([])} />}
      {selecting && (
        <ul class="list" aria-label="Choose devices">
          {rows.filter((d) => d.vpn).map((d) => {
            const name = d.vpn!.name;
            return (
              <li key={d.id}>
                <label class="row pick">
                  <input type="checkbox" checked={picked.includes(name)} onChange={(e) => setPicked(e.currentTarget.checked ? [...picked, name] : picked.filter((x) => x !== name))} />
                  <span class="who"><strong>{deviceLabel(d, devices)}</strong><span class="sub">{summary(d)}</span></span>
                  <StatePill d={d} />
                </label>
              </li>
            );
          })}
        </ul>
      )}
      {!selecting && sorted.length > 0 && (

        DEVICE_GROUPS.map((group, i) => {
          const list = sorted.filter((d) => deviceGroup(d) === i);
          return list.length > 0 && (
            <section key={group} aria-label={group}>
              <h2 class="ph-section">{group}</h2>
              <ul class="device-rows">{list.map((d) => <DeviceRow key={d.id} d={d} all={devices} />)}</ul>
            </section>
          );
        })
      )}
    </div>
  );
}
