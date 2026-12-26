// The machine's own settings: what it is, its name and notes, connecting it, and removing it.
import type { ComponentChildren } from "preact";
import { useState } from "preact/hooks";
import { read } from "../../../src/api";
import { sayWarnings } from "../../../src/modal";
import { useLiveMetrics, type DeviceVpn } from "../../../src/device-store";
import { ago, bytes } from "../../../src/format";
import { load, useTimeline } from "../../../src/store";
import { isWindowsPc, type Device } from "../../../src/types";
import { usePveHosts } from "../../../src/views/proxmox/data";
import { goHome, openPage } from "../../nav";
import { connectDevice } from "../security/apps";
import { Btn, confirmAsk, Facts, op, Said, Split, useAct, type Act, type Item } from "./parts";
import type { SectionProps } from "./types";
import { copyText } from "../../../src/crash";

function Names({ vpn, act }: { vpn: DeviceVpn; act: Act }) {
  const [display, setDisplay] = useState(vpn.display_name);
  const [type, setType] = useState(vpn.device_type);
  const [owner, setOwner] = useState(vpn.owner);
  const [note, setNote] = useState(vpn.note);
  const [place, setPlace] = useState(vpn.place);
  const name = vpn.name;
  const form = (save: () => Promise<unknown>, said: string, field: ComponentChildren) => (
    <form class="mt-form" onSubmit={(e) => (e.preventDefault(), void act.run(save, said))}>
      {field}
      <Btn submit disabled={act.busy}>Save</Btn>
    </form>
  );
  const text = (label: string, value: string, set: (v: string) => void, placeholder: string, max = 120) => (
    <label class="mt-field"><span>{label}</span><input value={value} maxLength={max} placeholder={placeholder} onInput={(e) => set(e.currentTarget.value)} /></label>
  );
  return (
    <>
      {form(() => op("clients.rename", { name, display_name: display }), "Name saved.", text("Name shown", display, setDisplay, name))}
      {form(() => op("clients.set_type", { name, device_type: type }), "Device type saved.", (
        <label class="mt-field"><span>Device type</span><select value={type} onChange={(e) => setType(e.currentTarget.value)}>{vpn.device_types.map((t) => <option key={t.key} value={t.key}>{t.label}</option>)}</select></label>
      ))}
      {form(() => op("clients.set_details", { name, owner, note }), "Details saved.", (
        <>
          {text("Owner", owner, setOwner, "Alex")}
          {text("Note", note, setNote, "Work phone")}
        </>
      ))}
      {vpn.endpoint_host && form(() => op("clients.set_place", { host: vpn.endpoint_host, place }), "Place label saved.", text(`Place label for ${vpn.endpoint_host}`, place, setPlace, vpn.place_label || "Home", 60))}
    </>
  );
}

function PcCode({ name }: { name: string }) {
  const act = useAct();
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [made, setMade] = useState<{ pc_code: string; address: string } | null>(null);
  async function create(e: Event) {
    e.preventDefault();
    const r = await act.run(async () => {
      const { totp_enabled } = await read<{ totp_enabled: boolean }>("app_tokens.list");
      if (!totp_enabled) throw new Error("Turn on two-factor sign-in under Settings, Security first.");
      return op<{ pc_code: string; address: string }>("clients.pc_code", { name, password, code });
    }, "");
    if (r) {
      setMade(r);
      setPassword("");
      setCode("");
    }
  }
  if (made) {
    return (
      <>
        <p>Type these in the app on the PC. The code works once, for 15 minutes.</p>
        <span class="dk-muted">Server address</span>
        <span class="mt-code">{made.address}</span>
        <span class="dk-muted">One-time code</span>
        <span class="mt-code">{made.pc_code}</span>
        <p class="dk-muted">The PC must be able to open this address: at home, over the VPN it already has, or from anywhere when OpsDesk has a public address.</p>
        <div class="mt-buttons">
          <Btn onClick={() => void copyText(made.pc_code)}>Copy the code</Btn>
          <Btn onClick={() => setMade(null)}>Done</Btn>
        </div>
      </>
    );
  }
  return (
    <form class="mt-form" onSubmit={(e) => void create(e)}>
      <p class="dk-muted">The app then makes the VPN connection itself, with a key that never leaves the PC. The old key stops working once the new one does. OpsDesk can manage the PC only after you allow it in the app.</p>
      <Said act={act} />
      <label class="mt-field"><span>Admin password</span><input type="password" autoComplete="current-password" value={password} required onInput={(e) => setPassword(e.currentTarget.value)} /></label>
      <label class="mt-field"><span>Two-factor code</span><input autoComplete="one-time-code" maxLength={19} value={code} required onInput={(e) => setCode(e.currentTarget.value)} /></label>
      <Btn submit kind="primary" disabled={act.busy || !password || !code.trim()}>Make a code</Btn>
    </form>
  );
}

function Activity({ device }: { device: Device }) {
  const { data, error } = useTimeline({ device: device.id, category: "all", limit: 6 });
  return (
    <>
      {error && <p class="dk-err" role="alert">{error}</p>}
      {!data && !error && <p class="dk-muted" role="status">Loading…</p>}
      {data && !data.events.length && <p class="dk-muted">No recent activity.</p>}
      {!!data?.events.length && <Facts rows={data.events.slice(0, 6).map((e) => [ago(e.ts), `${e.label}${e.detail ? `. ${e.detail}` : ""}`])} />}
      <Btn onClick={() => openPage(`/activity?device=${encodeURIComponent(device.id)}`)}>All activity</Btn>
    </>
  );
}

export function Settings({ device, detail, reload }: SectionProps) {
  const act = useAct(async () => {
    await load();
    reload();
  });
  const { hosts: pve } = usePveHosts();
  const live = useLiveMetrics(device.managed ? device.host_id : "");
  const vpn = detail.vpn;
  const info = detail.updates?.hostinfo;
  const host = detail.updates?.host;
  const win = detail.health?.windows;
  const pc = isWindowsPc(device) || !!win;
  const prot = detail.health?.protection;
  const load1 = live?.payload.load?.one ?? detail.health?.load.one;

  async function remove(kind: "host" | "vpn") {
    const name = kind === "host" ? host!.name : vpn!.name;
    const ok = await confirmAsk(
      kind === "host" ? `Stop managing ${name}?` : `Remove VPN profile ${name}?`,
      kind === "host"
        ? "OpsDesk no longer updates or watches it. Its history is kept."
        : "Deletes its keys and profile. It loses VPN access at once and needs a new profile to reconnect. A managed server on this address stops being managed.",
      kind === "host" ? "Stop managing" : "Remove permanently",
      true,
      name,
    );
    if (!ok) return;
    const done = await act.run(async () => {
      const r = await (kind === "host" ? op("patching.remove_host", { host_id: host!.id, confirm: name }) : op("clients.remove", { name, confirm: name }));
      sayWarnings((r as { warnings: string[] }).warnings);
      return true;
    }, "Removed.");
    // Nothing is left to show once the only thing that made it a device is gone.
    if (done && (kind === "vpn" ? !device.managed : !vpn)) goHome();
  }

  const stop = host && host.kind !== "local" ? { label: "Stop managing", danger: true, disabled: act.busy, run: () => void remove("host") } : undefined;
  const drop = vpn ? { label: "Remove VPN profile", danger: true, disabled: act.busy, run: () => void remove("vpn") } : undefined;
  const canCode = !!vpn && (pc || (!device.managed && ["desktop", "laptop", "other"].includes(device.type)));
  const link = (label: string, path: string) => <Btn onClick={() => openPage(path)}>{label}</Btn>;

  const items: Item[] = [
    {
      id: "about",
      title: "About this machine",
      tone: win?.restart_pending ? "warn" : undefined,
      sub: win?.restart_pending ? "Restart waiting" : "",
      detail: () => (
        <>
          {win?.restart_pending && <p class="mt-warn">Windows is waiting for a restart.</p>}
          {device.state.key === "waiting" && <p class="dk-muted">The first sample arrives within a minute.</p>}
          {pc && device.state.key === "not_connected" && <p class="dk-muted">Not connected. The app works only while someone is signed in to Windows.{device.state.since ? ` Last seen ${ago(device.state.since)}.` : ""}</p>}
          <Facts rows={[
            ["State", device.state.label],
            ["Address", device.this_server ? "This server" : device.address || vpn?.ip],
            ["Managed", device.managed ? (device.host_id === "local" ? "Directly, OpsDesk runs here" : pc ? "By the OpsDesk app" : `Over SSH${host?.ssh_user ? ` as ${host.ssh_user}` : ""}`) : "No"],
            ["System", win?.edition || device.facts.os],
            ["Version", win?.version],
            ["Signed in", win?.user && `${win.user}${win.is_admin ? " (administrator)" : ""}`],
            ["App version", win?.app_version],
            ["DNS leak protection", prot && (prot.dns ? "On" : "Off")],
            ["Kill switch", prot && (prot.kill ? "On" : "Off")],
            ["Kernel", info?.kernel_running],
            ["Running for", info?.booted_at ? ago(info.booted_at).replace(" ago", "") : ""],
            ["Processors", device.facts.vcpus ? String(device.facts.vcpus) : ""],
            ["Memory", device.facts.ram_total ? bytes(device.facts.ram_total) : ""],
            ["Load (1 min)", device.managed && !pc && load1 != null ? String(load1) : ""],
            ["Data this month", vpn ? bytes(vpn.usage.month_total) : ""],
          ]} />
          <div class="mt-buttons">
            {pve?.some((h) => h.host_id === device.host_id) && link("Manage its guests", `/devices/proxmox?host=${encodeURIComponent(device.host_id)}`)}
            {pc && link("Windows updates", "/updates")}
          </div>
        </>
      ),
    },
    {
      id: "names",
      title: "Name and notes",
      sub: vpn?.owner,
      detail: () => (vpn ? <Names vpn={vpn} act={act} /> : <p class="dk-muted">Names and notes belong to a VPN profile, and this machine has none.</p>),
    },
    ...(canCode ? [{ id: "code", title: "Connect with the app", detail: () => <PcCode name={vpn!.name} /> }] : []),
    ...(vpn && !device.managed
      ? [{
          id: "apps",
          title: canCode ? "Manage this PC" : "Connected app",
          detail: () => (
            <>
              <p>
                {canCode
                  ? "Make a token for this device and choose Manage a Windows PC. Paste it in the OpsDesk app, then switch on Let OpsDesk manage this PC."
                  : "Make a token so an app can look at or change this device."}
              </p>
              <Btn onClick={() => void act.run(() => connectDevice(vpn!.name, canCode ? "manage" : "look"), "")}>{canCode ? "Manage this PC" : "Connect an app"}</Btn>
            </>
          ),
        }]
      : []),
    { id: "activity", title: "Recent activity", detail: () => <Activity device={device} /> },
    ...(stop || drop
      ? [{
          id: "remove",
          title: "Remove",
          danger: true,
          del: stop ?? drop,
          menu: [stop, drop].filter((a) => !!a),
          detail: () => (
            <>
              {stop && <><p>Stop managing {host!.name}. OpsDesk no longer updates or watches it. Its history is kept.</p><Btn kind="danger" disabled={act.busy} onClick={stop.run}>Stop managing</Btn></>}
              {drop && <><p>Remove the VPN profile {vpn!.name}. The device loses VPN access at once.</p><Btn kind="danger" disabled={act.busy} onClick={drop.run}>Remove VPN profile</Btn></>}
              {device.host_id === "local" && <p class="dk-muted">The server OpsDesk runs on is always managed.</p>}
            </>
          ),
        }]
      : []),
  ];
  return (
    <>
      <Said act={act} />
      <Split label="Settings" items={items} />
    </>
  );
}
