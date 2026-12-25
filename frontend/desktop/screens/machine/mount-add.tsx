// A new mount: choose both ends, read the exact plan, then set it up.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../../src/api";
import type { DeviceShares } from "../../../src/device-store";
import { bytes } from "../../../src/format";
import { ask } from "../../../src/modal";
import type { Device } from "../../../src/types";
import { errText } from "../../pieces";
import { Btn, Facts, op, Said, Table, type Act } from "./parts";

type End = { packages?: string[]; writes?: string[]; mkdir?: string[]; credentials?: string; commands?: string[]; firewall?: string; firewall_note?: string; lines?: string[]; fstab?: string };
type Plan = {
  mount: { protocol: string; access: string; source: { host: string; path: string }; dest: { host: string; path: string } };
  source_changes: End;
  dest_changes: End;
  warnings?: string[];
  notes?: string[];
};
type Space = { drives?: { mount?: string; device?: string; free?: number; total?: number }[]; error?: string };
type Listing = { dirs: { path: string }[]; truncated?: boolean };
type Hosts = DeviceShares["hosts"];

const parent = (p: string) => p.replace(/\/+$/, "").replace(/\/[^/]*$/, "") || "/";

function Picker({ host, start, close }: { host: string; start: string; close: (path?: string) => void }) {
  const [path, setPath] = useState(start.startsWith("/") ? start : "/");
  const [data, setData] = useState<Listing | null>(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  useEffect(() => {
    let stop = false;
    setData(null);
    setError("");
    read<{ data: Listing }>("mounts.browse", { host, path }).then(
      (r) => !stop && setData(r.data),
      (e) => {
        if (stop) return;
        const msg = errText(e);
        // A folder that is not there yet: show the closest one that is.
        if (/no such folder/.test(msg) && path !== "/") {
          setNote(`${path} does not exist yet, so this starts higher up.`);
          setPath(parent(path));
        } else setError(msg);
      },
    );
    return () => void (stop = true);
  }, [path]);
  return (
    <div class="mt-window">
      <div class="mt-buttons">
        <Btn disabled={path === "/"} onClick={() => setPath(parent(path))}>Up</Btn>
        <span>{path}</span>
      </div>
      {note && <p class="dk-muted">{note}</p>}
      {error && <p class="dk-err" role="alert">{error}</p>}
      <div class="mt-pick">
        {!data && !error && <p class="dk-muted" role="status">Reading the folder…</p>}
        {data && !data.dirs.length && <p class="dk-muted">No folders in here.</p>}
        {data?.dirs.map((d) => <button type="button" key={d.path} onClick={() => setPath(d.path)}>{d.path.slice(d.path.lastIndexOf("/") + 1)}</button>)}
        {data?.truncated && <p class="dk-muted">There are more folders than fit here. Type the path instead.</p>}
      </div>
      <div class="dk-actions">
        <Btn kind="primary" disabled={path === "/" || !data} onClick={() => close(path)}>Use this folder</Btn>
        <Btn onClick={() => close()}>Cancel</Btn>
      </div>
    </div>
  );
}

type SideProps = { title: string; hosts: Hosts; host: string; setHost: (v: string) => void; path: string; setPath: (v: string) => void; start: string; placeholder: string };

function Side({ title, hosts, host, setHost, path, setPath, start, placeholder }: SideProps) {
  const [space, setSpace] = useState<Space | null>(null);
  const [error, setError] = useState("");
  const name = hosts.find((h) => h.id === host)?.name ?? "";
  const drives = () =>
    read<{ data: Space }>("mounts.drives", { host, path: path || "/" }).then((r) => (setSpace(r.data), setError("")), (e) => setError(errText(e)));
  const browse = () => ask<string>(`Choose a folder on ${name}`, (close) => <Picker host={host} start={path.trim() || start} close={close} />).then((p) => p && setPath(p));
  return (
    <>
      <strong>{title}</strong>
      <label class="mt-field">
        <span>Server</span>
        <select value={host} onChange={(e) => (setHost(e.currentTarget.value), setSpace(null))}>
          {hosts.map((h) => <option key={h.id} value={h.id}>{h.name}{h.kind === "local" ? " (this server)" : ""}</option>)}
        </select>
      </label>
      <label class="mt-field">
        <span>Folder</span>
        <input value={path} placeholder={placeholder} onInput={(e) => setPath(e.currentTarget.value)} />
      </label>
      <div class="mt-buttons">
        <Btn onClick={() => void browse()}>Browse</Btn>
        <Btn onClick={() => void drives()}>Drive space</Btn>
      </div>
      {error && <p class="dk-err" role="alert">{error}</p>}
      {space && !space.drives?.length && <p class="dk-muted">{space.error || "No drives found there."}</p>}
      {!!space?.drives?.length && <Table head={["Drive", "Free", "Size"]} rows={space.drives.map((d) => [d.mount || d.device || "", bytes(d.free ?? 0), bytes(d.total ?? 0)])} />}
    </>
  );
}

function PlanSide({ title, end }: { title: string; end: End }) {
  return (
    <>
      <strong>{title}</strong>
      <Facts rows={[
        ["Packages", end.packages?.join(", ")],
        ["Files to write", end.writes?.join(", ")],
        ["Folders to create", end.mkdir?.join(", ")],
        ["Credentials", end.credentials && `${end.credentials} (root only)`],
        ["Commands", end.commands?.join(", ")],
        ["Firewall", end.firewall || end.firewall_note],
      ]} />
      {!!end.lines?.length && <><span class="dk-muted">Export and share lines</span><pre class="mt-pre">{end.lines.join("\n")}</pre></>}
      {end.fstab && <><span class="dk-muted">In /etc/fstab</span><pre class="mt-pre">{end.fstab}</pre></>}
    </>
  );
}

function newId(): string {
  return "m-" + [...crypto.getRandomValues(new Uint8Array(4))].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function AddMount({ device, hosts, act, close }: { device: Device; hosts: Hosts; act: Act; close: () => void }) {
  const [srcHost, setSrcHost] = useState(device.host_id);
  const [srcPath, setSrcPath] = useState("/mnt/data");
  const [dstHost, setDstHost] = useState(hosts.find((h) => h.id !== device.host_id)?.id ?? device.host_id);
  const [dstPath, setDstPath] = useState("");
  const [protocol, setProtocol] = useState("nfs");
  const [access, setAccess] = useState("ro");
  const [owner, setOwner] = useState("");
  const [permanent, setPermanent] = useState(true);
  const [bootOnlyVpn, setBootOnlyVpn] = useState(true);
  const [overwrite, setOverwrite] = useState(false);
  const [rwAck, setRwAck] = useState(false);
  const [plan, setPlan] = useState<{ id: string; plan: Plan } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const payload = (id: string) => ({
    mount_id: id,
    source_host_id: srcHost,
    source_path: srcPath.trim(),
    dest_host_id: dstHost,
    dest_path: dstPath.trim(),
    protocol,
    access,
    owner_user: owner.trim(),
    permanent: permanent ? "on" : "",
    boot_only_vpn: bootOnlyVpn ? "on" : "",
    overwrite: overwrite ? "on" : "",
    rw_ack: rwAck ? "on" : "",
  });

  async function review(e: Event) {
    e.preventDefault();
    setBusy(true);
    setError("");
    const id = newId();
    try {
      const r = await op<{ plan: Plan }>("mounts.plan", payload(id));
      setPlan({ id, plan: r.plan });
    } catch (err) {
      setError(errText(err));
    } finally {
      setBusy(false);
    }
  }

  async function apply() {
    if (plan && (await act.run(() => op("mounts.apply", payload(plan.id)), "Setting up the mount…"))) close();
  }

  const check = (label: string, on: boolean, set: (v: boolean) => void, required = false) => (
    <label class="mt-check"><input type="checkbox" checked={on} required={required} onChange={(e) => set(e.currentTarget.checked)} />{label}</label>
  );

  return (
    <div class="mt-detail mt-solo" onKeyDown={(e) => e.key === "Escape" && !busy && !act.busy && (plan ? setPlan(null) : close())}>
      <div class="mt-body">
        <div class="mt-head"><h2 class="ph-section">{plan ? "Review the plan" : "New mount"}</h2><Btn onClick={close}>Close</Btn></div>
        <Said act={{ error: error || act.error, note: "" }} />
        {!plan ? (
          <form class="mt-form" onSubmit={(e) => void review(e)}>
            <Side title="From (shares the folder)" hosts={hosts} host={srcHost} setHost={setSrcHost} path={srcPath} setPath={setSrcPath} start="/" placeholder="/mnt/data/media" />
            <Side title="To (mounts the folder; folder is optional)" hosts={hosts} host={dstHost} setHost={setDstHost} path={dstPath} setPath={setDstPath} start="/mnt" placeholder="/mnt/media" />
            <label class="mt-field"><span>Protocol</span><select value={protocol} onChange={(e) => setProtocol(e.currentTarget.value)}><option value="nfs">NFS</option><option value="cifs">Samba (CIFS)</option></select></label>
            <label class="mt-field"><span>Access</span><select value={access} onChange={(e) => setAccess(e.currentTarget.value)}><option value="ro">Read only</option><option value="rw">Read and write</option></select></label>
            <label class="mt-field">
              <span>User that reads and writes the files (optional)</span>
              <input value={owner} placeholder="root, plex, www-data…" autoCapitalize="none" autoComplete="off" onInput={(e) => setOwner(e.currentTarget.value)} />
              <small>A user on the machine that mounts it. Left empty, NFS treats root there as a guest, which often cannot write.</small>
            </label>
            {check("Make permanent (/etc/fstab)", permanent, setPermanent)}
            {check("Mount at start-up only when the VPN is up", bootOnlyVpn, setBootOnlyVpn)}
            {check("Mount over the folder even if it is not empty", overwrite, setOverwrite)}
            {access === "rw" && check("I understand that both machines can then change these files", rwAck, setRwAck, true)}
            <Btn submit kind="primary" disabled={busy || !srcPath.trim()}>{busy ? "Building the plan…" : "Review what changes"}</Btn>
          </form>
        ) : (
          <>
            <p>{plan.plan.mount.source.host}:{plan.plan.mount.source.path} to {plan.plan.mount.dest.host}:{plan.plan.mount.dest.path} ({plan.plan.mount.protocol.toUpperCase()}, {plan.plan.mount.access})</p>
            <PlanSide title={`On ${plan.plan.mount.source.host} (from)`} end={plan.plan.source_changes} />
            <PlanSide title={`On ${plan.plan.mount.dest.host} (to)`} end={plan.plan.dest_changes} />
            {plan.plan.warnings?.map((w, i) => <p class="mt-bad" key={i}>{w}</p>)}
            {!!plan.plan.notes?.length && <p class="dk-muted">{plan.plan.notes.join(". ")}</p>}
            <p class="dk-muted">Nothing has changed yet. If any step fails, what was done is undone.</p>
            <div class="mt-buttons">
              <Btn kind="primary" disabled={act.busy} onClick={() => void apply()}>{act.busy ? "Setting up…" : "Set up this mount"}</Btn>
              <Btn disabled={act.busy} onClick={() => setPlan(null)}>Change something</Btn>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
