// Shares tab for a managed device: folders shared or mounted on this machine (check, detail,
// remove) plus adding a new mount (browse folders, drive space, review exact plan, apply).
// Running mount jobs arrive as keyed `job` stream events (zero polling).
import { pickFolder } from "./folder-picker";
import { useState } from "preact/hooks";
import { read } from "../../api";
import { type DeviceShares, type MountRow, loadDeviceJobs, useMountJobs } from "../../device-store";
import { ago, bytes } from "../../format";
import type { Device } from "../../types";
import { Confirm, Status, errMessage, op } from "../network/common";

type DriveItem = { mount?: string; device?: string; free?: number; total?: number; used?: number; pct?: number };
type DrivesData = { drives?: DriveItem[]; drive?: string; error?: string };
type MountPlanEnd = {
  packages?: string[];
  writes?: string[];
  mkdir?: string[];
  credentials?: string;
  commands?: string[];
  firewall?: string;
  firewall_note?: string;
  lines?: string[];
  fstab?: string;
};
type MountPlan = {
  mount: { id: string; protocol: string; access: string; source: { host: string; path: string }; dest: { host: string; path: string } };
  source_changes: MountPlanEnd;
  dest_changes: MountPlanEnd;
  warnings?: string[];
  notes?: string[];
};

function newMountId(): string {
  const buf = new Uint8Array(4);
  crypto.getRandomValues(buf);
  return "m-" + [...buf].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function mountTone(state: string): string {
  if (state === "mounted") return "ok";
  if (state === "applying" || state === "removing") return "wait";
  if (state === "error") return "bad";
  return "warn";
}

function PlanSide({ title, end }: { title: string; end: MountPlanEnd }) {
  return (
    <section class="card flow">
      <h3>{title}</h3>
      <dl>
        {(end.packages ?? []).length > 0 && <><dt>Packages</dt><dd class="mono">{end.packages!.join(", ")}</dd></>}
        {(end.writes ?? []).length > 0 && <><dt>Files to write</dt><dd class="mono">{end.writes!.join(", ")}</dd></>}
        {(end.mkdir ?? []).length > 0 && <><dt>Folders to create</dt><dd class="mono">{end.mkdir!.join(", ")}</dd></>}
        {end.credentials && <><dt>Credentials</dt><dd class="mono">{end.credentials} (root only)</dd></>}
        {(end.commands ?? []).length > 0 && <><dt>Commands</dt><dd class="mono">{end.commands!.join(", ")}</dd></>}
        {end.firewall && <><dt>Firewall</dt><dd class="mono">{end.firewall}</dd></>}
        {!end.firewall && end.firewall_note && <><dt>Firewall</dt><dd>{end.firewall_note}</dd></>}
      </dl>
      {(end.lines ?? []).length > 0 && (
        <div>
          <p class="sub">Export / share lines:</p>
          <pre class="cmd">{end.lines!.join("\n")}</pre>
        </div>
      )}
      {end.fstab && (
        <div>
          <p class="sub">In /etc/fstab:</p>
          <pre class="cmd">{end.fstab}</pre>
        </div>
      )}
    </section>
  );
}

function MountCard({
  m,
  busy,
  onCheck,
  onRemove,
}: {
  m: MountRow;
  busy: boolean;
  onCheck: (id: string) => Promise<void>;
  onRemove: (id: string) => Promise<void>;
}) {
  const [detailOpen, setDetailOpen] = useState(false);
  const [fresh, setFresh] = useState<Record<string, unknown> | null>(null);
  const [loadingFresh, setLoadingFresh] = useState(false);
  const [freshError, setFreshError] = useState("");
  const inProgress = m.state === "applying" || m.state === "removing";

  async function readFresh() {
    setLoadingFresh(true);
    setFreshError("");
    try {
      const res = await read<{ mount: Record<string, unknown> | null }>("mounts.detail", { mount_id: m.id });
      setFresh(res.mount);
    } catch (e) {
      setFreshError(errMessage(e));
    } finally {
      setLoadingFresh(false);
    }
  }

  async function toggleDetails() {
    const next = !detailOpen;
    setDetailOpen(next);
    if (next && !fresh) await readFresh();
  }

  return (
    <section class="card flow" aria-label={`Mount ${m.dest_path}`}>
      <div class="head">
        <h3>
          {m.role === "shares" ? "Sharing" : "Mounted"}: <span class="mono">{m.role === "shares" ? m.source_path : m.dest_path}</span>
        </h3>
        <span class={`pill tone-${mountTone(m.state)}`}>{m.state}</span>
      </div>
      <dl>
        <dt>Source</dt>
        <dd class="mono">
          <a href={`/app/devices/${encodeURIComponent(m.source_device_id)}`}>{m.source_name}</a>:{m.source_path}
        </dd>
        <dt>Destination</dt>
        <dd class="mono">
          <a href={`/app/devices/${encodeURIComponent(m.dest_device_id)}`}>{m.dest_name}</a>:{m.dest_path}
        </dd>
        <dt>Protocol</dt>
        <dd>{m.protocol === "nfs" ? "NFS" : "Samba (CIFS)"} · {m.access === "rw" ? "read-write" : "read-only"}</dd>
        <dt>Owner</dt>
        <dd>{m.owner_user || "root"}{m.owner_uid !== null ? ` (${m.owner_uid}:${m.owner_gid ?? ""})` : ""}</dd>
        <dt>Permanent</dt>
        <dd>{m.permanent ? `Yes (/etc/fstab)${m.boot_only_vpn ? " · waits for VPN" : ""}` : "No (temporary)"}</dd>
        <dt>Checked</dt>
        <dd>
          {m.checked_at ? ago(m.checked_at) : "Never"}
          {m.state_detail ? ` · ${m.state_detail}` : ""}
        </dd>
      </dl>

      <div class="btn-row">
        <button type="button" class="btn secondary" disabled={busy || inProgress} onClick={() => void onCheck(m.id)}>
          Check now
        </button>
        <button type="button" class="btn secondary" onClick={() => void toggleDetails()}>
          {detailOpen ? "Hide details" : "Details"}
        </button>
        {!inProgress && (
          <Confirm
            label="Remove mount"
            title={`Remove mount ${m.dest_path}?`}
            confirmLabel="Remove"
            secondary
            busy={busy}
            onConfirm={() => onRemove(m.id)}
          >
            Unmounts it on {m.dest_name}, removes it from /etc/fstab and removes the share
            {m.has_firewall ? " and firewall rule" : ""} on {m.source_name}. No data is deleted; installed packages stay.
          </Confirm>
        )}
      </div>

      {detailOpen && (
        <div class="flow">
          {loadingFresh && <p class="sub">Loading details…</p>}
          {m.fstab && (
            <div>
              <p class="sub">In /etc/fstab:</p>
              <pre class="cmd">{m.fstab}</pre>
            </div>
          )}
          {m.source_lines.length > 0 && (
            <div>
              <p class="sub">On {m.source_name}:</p>
              <pre class="cmd">{m.source_lines.join("\n")}</pre>
            </div>
          )}
          {m.source_steps.length > 0 && (
            <div>
              <p class="sub">Done on {m.source_name}:</p>
              <ul>{m.source_steps.map((s, i) => <li key={i}>{s}</li>)}</ul>
            </div>
          )}
          {m.dest_steps.length > 0 && (
            <div>
              <p class="sub">Done on {m.dest_name}:</p>
              <ul>{m.dest_steps.map((s, i) => <li key={i}>{s}</li>)}</ul>
            </div>
          )}
          {freshError && <p class="error" role="alert">{freshError} <button type="button" class="btn secondary" onClick={() => void readFresh()}>Try again</button></p>}
          {fresh === null && !loadingFresh && !freshError && <p class="sub">Mount record is no longer present.</p>}
        </div>
      )}
    </section>
  );
}

export function DeviceSharesTab({
  device,
  shares,
  reload,
}: {
  device: Device;
  shares: DeviceShares | null;
  reload: () => void;
}) {
  const mountJobs = useMountJobs();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");

  // Add-a-mount wizard state
  const hosts = shares?.hosts ?? [];
  const otherHost = hosts.find((h) => h.id !== device.host_id)?.id ?? device.host_id;
  const [addOpen, setAddOpen] = useState(false);
  const [mountId, setMountId] = useState("");
  const [srcHost, setSrcHost] = useState(device.host_id);
  const [srcPath, setSrcPath] = useState("/mnt/data");
  const [dstHost, setDstHost] = useState(otherHost);
  const [dstPath, setDstPath] = useState("");
  const [protocol, setProtocol] = useState("nfs");
  const [access, setAccess] = useState("ro");
  const [ownerUser, setOwnerUser] = useState("");
  const [permanent, setPermanent] = useState(true);
  const [bootOnlyVpn, setBootOnlyVpn] = useState(true);
  const [overwrite, setOverwrite] = useState(false);
  const [rwAck, setRwAck] = useState(false);

  const [srcDrives, setSrcDrives] = useState<DrivesData | null>(null);
  const [dstDrives, setDstDrives] = useState<DrivesData | null>(null);
  const [plan, setPlan] = useState<MountPlan | null>(null);

  if (!shares) return <p class="muted">Loading shared folders…</p>;

  const activeJobs = mountJobs.filter((j) => j.state === "running");

  async function run<T>(fn: () => Promise<T>, done: string): Promise<T | undefined> {
    setBusy(true);
    setError("");
    setNote("");
    try {
      const r = await fn();
      await loadDeviceJobs();
      reload();
      setNote(done);
      return r;
    } catch (e) {
      setError(errMessage(e));
      return undefined;
    } finally {
      setBusy(false);
    }
  }

  async function drivesSide(side: "src" | "dst", host: string, path: string) {
    setError("");
    try {
      const res = await read<{ data: DrivesData }>("mounts.drives", { host, path: path || "/" });
      if (side === "src") setSrcDrives(res.data);
      else setDstDrives(res.data);
    } catch (e) {
      setError(errMessage(e));
    }
  }

  function formPayload(id: string) {
    return {
      mount_id: id,
      source_host_id: srcHost,
      source_path: srcPath.trim(),
      dest_host_id: dstHost,
      dest_path: dstPath.trim(),
      protocol,
      access,
      owner_user: ownerUser.trim(),
      permanent: permanent ? "on" : "",
      boot_only_vpn: bootOnlyVpn ? "on" : "",
      overwrite: overwrite ? "on" : "",
      rw_ack: rwAck ? "on" : "",
    };
  }

  async function reviewPlan(e: Event) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setNote("");
    const id = newMountId();
    try {
      const res = await op<{ plan: MountPlan }>("mounts.plan", formPayload(id));
      setMountId(id);
      setPlan(res.plan);
    } catch (err) {
      setError(errMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function applyPlan() {
    if (!plan || !mountId) return;
    const res = await run(() => op("mounts.apply", formPayload(mountId)), "Setting up mount…");
    if (res) {
      setPlan(null);
      setAddOpen(false);
      setMountId("");
    }
  }

  return (
    <div class="stack">
      <Status error={error} note={note} />

      {activeJobs.map((j) => (
        <section class="card ov-head tone-wait" key={j.id} role="status" aria-live="polite">
          <strong>{j.label}</strong>
          <p class="sub">{j.detail} (updates live)</p>
        </section>
      ))}

      <div class="section-head">
        <h2 class="ph-section">Shared &amp; mounted folders</h2>
        {hosts.length >= 2 && (
          <button data-plus={addOpen ? undefined : "Shared folder"}
            type="button"
            class="btn secondary"
            onClick={() => {
              setAddOpen(!addOpen);
              setPlan(null);
              if (!dstHost || dstHost === srcHost) setDstHost(otherHost);
            }}
          >
            {addOpen ? "Close form" : "Add a mount"}
          </button>
        )}
      </div>

      {shares.mounts.length === 0 ? (
        <p class="muted">
          {device.name} neither shares nor mounts a folder yet.
          {hosts.length < 2 ? " Add another managed server first to share folders between servers." : ""}
        </p>
      ) : (
        <div class="stack">
          {shares.mounts.map((m) => (
            <MountCard
              key={m.id}
              m={m}
              busy={busy}
              onCheck={async (id) => {
                await run(() => op("mounts.check", { mount_id: id }), "Mount checked.");
              }}
              onRemove={async (id) => {
                await run(() => op("mounts.remove", { mount_id: id }), "Removing mount…");
              }}
            />
          ))}
        </div>
      )}

      {addOpen && hosts.length >= 2 && !plan && (
        <form class="card net-form" onSubmit={reviewPlan} aria-label="Add a mount">
          <h2 class="ph-section">New shared folder mount</h2>

          <div class="cards">
            <div class="flow">
              <h3>Source (shares the folder)</h3>
              <label class="field">
                <span>Server</span>
                <select value={srcHost} onChange={(e) => (setSrcHost(e.currentTarget.value), setSrcDrives(null))}>
                  {hosts.map((h) => (
                    <option key={h.id} value={h.id}>{h.name}{h.kind === "local" ? " (this server)" : ""}</option>
                  ))}
                </select>
              </label>
              <label class="field">
                <span>Folder</span>
                <input value={srcPath} required placeholder="/mnt/data/media" onInput={(e) => setSrcPath(e.currentTarget.value)} />
              </label>
              <div class="btn-row">
                <button type="button" class="btn secondary" onClick={() => void pickFolder(srcHost, hosts.find((h) => h.id === srcHost)?.name ?? "", srcPath).then((p) => p && setSrcPath(p))}>Browse</button>
                <button type="button" class="btn secondary" onClick={() => void drivesSide("src", srcHost, srcPath)}>Drive space</button>
              </div>
              {srcDrives && !srcDrives.drives?.length && <p class="muted">{srcDrives.error || "No drives found there."}</p>}
              {srcDrives?.drives && srcDrives.drives.length > 0 && (
                <div class="table-wrap">
                  <table class="table">
                    <thead><tr><th>Drive</th><th class="num">Free</th><th class="num">Size</th></tr></thead>
                    <tbody>
                      {srcDrives.drives.map((dr, i) => (
                        <tr key={i}>
                          <td class="mono">{dr.mount || dr.device}</td>
                          <td class="num">{bytes(dr.free ?? 0)}</td>
                          <td class="num">{bytes(dr.total ?? 0)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div class="flow">
              <h3>Destination (mounts the folder)</h3>
              <label class="field">
                <span>Server</span>
                <select value={dstHost} onChange={(e) => (setDstHost(e.currentTarget.value), setDstDrives(null))}>
                  {hosts.map((h) => (
                    <option key={h.id} value={h.id}>{h.name}{h.kind === "local" ? " (this server)" : ""}</option>
                  ))}
                </select>
              </label>
              <label class="field">
                <span>Folder (optional)</span>
                <input value={dstPath} placeholder="/mnt/media" onInput={(e) => setDstPath(e.currentTarget.value)} />
              </label>
              <div class="btn-row">
                <button type="button" class="btn secondary" onClick={() => void pickFolder(dstHost, hosts.find((h) => h.id === dstHost)?.name ?? "", dstPath || "/mnt").then((p) => p && setDstPath(p))}>Browse</button>
                <button type="button" class="btn secondary" onClick={() => void drivesSide("dst", dstHost, dstPath || "/")}>Drive space</button>
              </div>
              {dstDrives && !dstDrives.drives?.length && <p class="muted">{dstDrives.error || "No drives found there."}</p>}
              {dstDrives?.drives && dstDrives.drives.length > 0 && (
                <div class="table-wrap">
                  <table class="table">
                    <thead><tr><th>Drive</th><th class="num">Free</th><th class="num">Size</th></tr></thead>
                    <tbody>
                      {dstDrives.drives.map((dr, i) => (
                        <tr key={i}>
                          <td class="mono">{dr.mount || dr.device}</td>
                          <td class="num">{bytes(dr.free ?? 0)}</td>
                          <td class="num">{bytes(dr.total ?? 0)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>

          <div class="btn-row">
            <label class="field">
              <span>Protocol</span>
              <select value={protocol} onChange={(e) => setProtocol(e.currentTarget.value)}>
                <option value="nfs">NFS</option>
                <option value="cifs">Samba (CIFS)</option>
              </select>
            </label>
            <label class="field">
              <span>Access</span>
              <select value={access} onChange={(e) => setAccess(e.currentTarget.value)}>
                <option value="ro">Read-only</option>
                <option value="rw">Read-write</option>
              </select>
            </label>
            <label class="field">
              <span>User that reads and writes the files (optional)</span>
              <input value={ownerUser} placeholder="root, plex, www-data…" autocapitalize="none" autocomplete="off" onInput={(e) => setOwnerUser(e.currentTarget.value)} />
              <small class="muted">A user on the machine that mounts it. Leave empty and NFS treats root there as a guest, which often cannot write.</small>
            </label>
          </div>

          <label class="check">
            <input type="checkbox" checked={permanent} onChange={(e) => setPermanent(e.currentTarget.checked)} />
            Make permanent (/etc/fstab)
          </label>
          <label class="check">
            <input type="checkbox" checked={bootOnlyVpn} onChange={(e) => setBootOnlyVpn(e.currentTarget.checked)} />
            Mount at boot only when the VPN is up
          </label>
          <label class="check">
            <input type="checkbox" checked={overwrite} onChange={(e) => setOverwrite(e.currentTarget.checked)} />
            Mount over destination folder even if not empty
          </label>
          {access === "rw" && (
            <label class="check">
              <input type="checkbox" checked={rwAck} onChange={(e) => setRwAck(e.currentTarget.checked)} required />
              I understand read-write lets both machines change these files
            </label>
          )}

          <div class="btn-row">
            <button type="submit" class="btn" disabled={busy}>
              {busy ? "Building plan…" : "Review what changes"}
            </button>
            <button type="button" class="btn secondary" onClick={() => setAddOpen(false)}>Cancel</button>
          </div>
        </form>
      )}

      {addOpen && plan && (
        <section class="stack" aria-label="Review mount plan">
          <h2 class="ph-section">Review mount plan</h2>
          <p class="mono">
            {plan.mount.source.host}:{plan.mount.source.path} → {plan.mount.dest.host}:{plan.mount.dest.path} ({plan.mount.protocol.toUpperCase()} · {plan.mount.access})
          </p>
          <div class="cards">
            <PlanSide title={`${plan.mount.source.host} (source)`} end={plan.source_changes} />
            <PlanSide title={`${plan.mount.dest.host} (destination)`} end={plan.dest_changes} />
          </div>
          {(plan.warnings ?? []).map((w, i) => (
            <p class="error" key={i}>{w}</p>
          ))}
          {(plan.notes ?? []).length > 0 && <p class="sub">{plan.notes!.join(" · ")}</p>}
          <p class="sub">Nothing has changed yet. If any step fails, what was done is undone.</p>
          <div class="btn-row">
            <button type="button" class="btn" disabled={busy} onClick={() => void applyPlan()}>
              {busy ? "Setting up…" : "Set up this mount"}
            </button>
            <button type="button" class="btn secondary" disabled={busy} onClick={() => setPlan(null)}>
              Change something
            </button>
          </div>
        </section>
      )}
    </div>
  );
}
