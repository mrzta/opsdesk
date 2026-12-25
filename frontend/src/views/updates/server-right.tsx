// Restart, policy, Proxmox and maintenance sections.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { ago } from "../../format";
import type { PolicyRow } from "./common";
import type { DeviceUpdates } from "../../device-store";
import type { Device } from "../../types";
import { op } from "../network/common";
import { ProxmoxSection } from "../device/proxmox";
import type { ServerRun } from "./server-types";

export function ServerUpdatesRight({
  device,
  updates,
  busy,
  rebootOpen,
  setRebootOpen,
  rebootConfirm,
  setRebootConfirm,
  rebootAt,
  setRebootAt,
  assignId,
  setAssignId,
  wave,
  setWave,
  form,
  setField,
  ackLocalReboot,
  setAckLocalReboot,
  ackEngine,
  setAckEngine,
  adoptAck,
  setAdoptAck,
  removeOpen,
  setRemoveOpen,
  removeConfirm,
  setRemoveConfirm,
  overrideReason,
  run,
  removeHost,
  acting,
}: {
  device: Device;
  updates: DeviceUpdates;
  busy: boolean;
  acting: boolean;
  rebootOpen: boolean;
  setRebootOpen: (value: boolean) => void;
  rebootConfirm: string;
  setRebootConfirm: (value: string) => void;
  rebootAt: string;
  setRebootAt: (value: string) => void;
  assignId: string;
  setAssignId: (value: string) => void;
  wave: string;
  setWave: (value: string) => void;
  form: Record<string, string>;
  setField: (key: string, value: string) => void;
  ackLocalReboot: boolean;
  setAckLocalReboot: (value: boolean) => void;
  ackEngine: boolean;
  setAckEngine: (value: boolean) => void;
  adoptAck: boolean;
  setAdoptAck: (value: boolean) => void;
  removeOpen: boolean;
  setRemoveOpen: (value: boolean) => void;
  removeConfirm: string;
  setRemoveConfirm: (value: string) => void;
  overrideReason: string;
  run: ServerRun;
  removeHost: (e: Event) => void;
}) {
  const { host, reboot, freeze, handmade } = updates;

  // "Cancel scheduled reboot" only when one is planned. Read again after every action; if it can't be read, offer it.
  const [planned, setPlanned] = useState(false);
  useEffect(() => {
    if (busy || acting) return;
    read<{ hosts: PolicyRow[] }>("patching.policies_fleet").then(
      (r) => setPlanned(!!r.hosts.find((h) => h.host_id === host.id)?.reboot_at),
      () => setPlanned(true),
    );
  }, [host.id, busy, acting]);

  return (
    <div class="upd-col">
      <section class="choice" aria-label="Reboot">
        <h2 class="ph-section">Restart</h2>
        <p class="sub">{reboot.required ? `Reboot required${reboot.since ? ` since ${ago(reboot.since)}` : ""}${reboot.packages.length ? ` (${reboot.packages.join(", ")})` : ""}.` : "No reboot needed."}</p>
        <div class="btn-row">
          {!rebootOpen && <button type="button" class="btn danger" disabled={busy} onClick={() => setRebootOpen(true)}>Reboot now…</button>}
          <form class="btn-row" onSubmit={(e) => { e.preventDefault(); void run(() => op("patching.reboot_schedule", { host_id: host.id, at_raw: rebootAt, override: freeze ? overrideReason : "" }), "Reboot scheduled."); }}>
            <input type="datetime-local" aria-label="Schedule reboot time" value={rebootAt} onInput={(e) => setRebootAt(e.currentTarget.value)} required />
            <button type="submit" class="btn secondary" disabled={busy}>Schedule reboot</button>
          </form>
          {planned && <button type="button" class="btn-link" disabled={busy} onClick={() => void run(() => op("patching.reboot_cancel", { host_id: host.id }), "Scheduled reboot cancelled.")}>Cancel scheduled reboot</button>}
        </div>
        {rebootOpen && (
          <form
            class="confirm"
            onSubmit={(e) => {
              e.preventDefault();
              void run(
                () => op("patching.reboot_now", { host_id: host.id, confirm: rebootConfirm.trim(), override: freeze ? overrideReason : "" }),
                `Reboot sent to ${host.name}.`,
              ).then((ok) => {
                if (ok) {
                  setRebootOpen(false);
                  setRebootConfirm("");
                }
              });
            }}
          >
            <strong>Reboot {host.name} now?</strong>
            <p class="muted">Every service and container on {host.name} stops while it restarts.{device.this_server ? " OpsDesk runs on this server: OpsDesk and the VPN are away until it is up." : ""}</p>
            <label class="field"><span>Type <span class="mono">{host.name}</span> to confirm</span><input value={rebootConfirm} autoComplete="off" placeholder={host.name} onInput={(e) => setRebootConfirm(e.currentTarget.value)} required /></label>
            <div class="btn-row">
              <button type="submit" class="btn danger" disabled={busy || rebootConfirm.trim() !== host.name}>{busy ? "Rebooting…" : "Reboot now"}</button>
              <button type="button" class="btn secondary" onClick={() => { setRebootOpen(false); setRebootConfirm(""); }}>Cancel</button>
            </div>
          </form>
        )}
      </section>

      <section class="choice" aria-label="Policy and wave">
        <h2 class="ph-section">Policy</h2>
        <p class="sub">Current: <strong>{updates.policy.name || "default"}</strong> · {updates.policy.os_updates || "all"} updates{updates.policy.window?.start ? ` (${updates.policy.window.start}–${updates.policy.window.end})` : ""}{updates.next_run ? ` · next window ${new Date(updates.next_run * 1000).toLocaleString()}` : ""}</p>
        <form class="btn-row" onSubmit={(e) => { e.preventDefault(); void run(() => op("patching.policy_assign", { host_id: host.id, policy_id: assignId }), "Policy assigned."); }}>
          <select aria-label="Assigned policy" value={assignId} onChange={(e) => setAssignId(e.currentTarget.value)}>{updates.all_policies.map((p) => <option key={p.id} value={p.id}>{p.name}{p.is_default ? " (default)" : ""}</option>)}</select>
          <button type="submit" class="btn secondary" disabled={busy}>Assign &amp; apply</button>
        </form>
        {host.kind === "remote" && (
          <form class="btn-row" onSubmit={(e) => { e.preventDefault(); void run(() => op("patching.wave_set", { host_id: host.id, wave }), "Update wave saved."); }}>
            <span class="sub">Update all wave</span>
            <select aria-label="Update all wave" value={wave} onChange={(e) => setWave(e.currentTarget.value)}><option value="main">Main</option><option value="canary">Canary</option></select>
            <button type="submit" class="btn secondary" disabled={busy}>Save wave</button>
          </form>
        )}
        <details>
          <summary>Edit policy settings</summary>
          <form class="net-form" onSubmit={(e) => { e.preventDefault(); void run(() => op("patching.policy_save", { host_id: host.id, form, ack_local_reboot: ackLocalReboot, ack_engine: ackEngine }), "Policy saved and written to host."); }}>
            <label class="field"><span>Policy name</span><input value={form.name ?? ""} onInput={(e) => setField("name", e.currentTarget.value)} /></label>
            <label class="field"><span>OS updates</span><select value={form.os_updates ?? "all"} onChange={(e) => setField("os_updates", e.currentTarget.value)}><option value="off">Off</option><option value="security">Security only</option><option value="all">All updates</option></select></label>
            <div class="btn-row"><label class="field"><span>Window start</span><input type="time" value={form.window_start ?? "03:00"} onInput={(e) => setField("window_start", e.currentTarget.value)} /></label><label class="field"><span>Window end</span><input type="time" value={form.window_end ?? "05:00"} onInput={(e) => setField("window_end", e.currentTarget.value)} /></label></div>
            <label class="field"><span>Automatic reboot</span><select value={form.auto_reboot ?? "never"} onChange={(e) => setField("auto_reboot", e.currentTarget.value)}><option value="never">Never</option><option value="window">In the window when required</option><option value="weekday">On a chosen weekday</option></select></label>
            {form.auto_reboot === "weekday" && <label class="field"><span>Reboot weekday</span><select value={form.reboot_weekday ?? "sun"} onChange={(e) => setField("reboot_weekday", e.currentTarget.value)}>{["mon", "tue", "wed", "thu", "fri", "sat", "sun"].map((d) => <option key={d} value={d}>{d.toUpperCase()}</option>)}</select></label>}
            {device.this_server && form.auto_reboot !== "never" && <label class="check"><input type="checkbox" checked={ackLocalReboot} onChange={(e) => setAckLocalReboot(e.currentTarget.checked)} />Acknowledge: automatic reboot on this server drops every VPN session</label>}
            <label class="field"><span>Excluded packages</span><input value={form.excluded_packages ?? ""} placeholder="docker-ce, containerd.io" onInput={(e) => setField("excluded_packages", e.currentTarget.value)} /></label>
            {updates.engine_excluded.length > 0 && <label class="check"><input type="checkbox" checked={ackEngine} onChange={(e) => setAckEngine(e.currentTarget.checked)} />Acknowledge removing Docker engine exclusions if edited above</label>}
            <label class="field"><span>Container stacks mode</span><select value={form.stacks_mode ?? "auto"} onChange={(e) => setField("stacks_mode", e.currentTarget.value)}><option value="auto">Auto-update</option><option value="notify">Notify only</option><option value="manual">Manual only</option><option value="off">Off</option></select></label>
            <label class="field"><span>Stack root</span><input value={form.stacks_root ?? "/srv/stacks"} onInput={(e) => setField("stacks_root", e.currentTarget.value)} /></label>
            <label class="field"><span>Protected stacks</span><input value={form.stacks_protected ?? ""} onInput={(e) => setField("stacks_protected", e.currentTarget.value)} /></label>
            <label class="field"><span>Notify mode</span><select value={form.notify_mode ?? "alerts"} onChange={(e) => setField("notify_mode", e.currentTarget.value)}><option value="alerts">Alert destinations</option><option value="topic">Own ntfy topic</option><option value="none">None (record only)</option></select></label>
            {form.notify_mode === "topic" && <label class="field"><span>ntfy topic</span><input required value={form.notify_topic ?? ""} onInput={(e) => setField("notify_topic", e.currentTarget.value)} /></label>}
            <div><button type="submit" class="btn" disabled={busy}>Save policy</button></div>
          </form>
        </details>
      </section>
      <ProxmoxSection updates={updates} busy={busy} run={run} />
      {(host.kind === "remote" || (handmade.present && host.updates_owner)) && (
        <section class="choice" aria-label="Maintenance">
          <h2 class="ph-section">Management</h2>
          {handmade.present && host.updates_owner && (
            <details>
              <summary>Switch from its own update setup to OpsDesk</summary>
              <form class="net-form" onSubmit={(e) => { e.preventDefault(); void run(() => op("patching.adopt", { host_id: host.id, form, ack: adoptAck }), "OpsDesk now manages updates on this host."); }}>
                <p class="sub">Old files are backed up in <span class="mono">/var/backups/opsdesk-patching/</span> and removed. The OpsDesk policy settings shown here are written as they stand; settings from the old files are not converted. Nothing is installed or rebooted now.</p>
                <label class="check"><input type="checkbox" checked={adoptAck} onChange={(e) => setAdoptAck(e.currentTarget.checked)} required />Let OpsDesk manage updates on {host.name} (old files are backed up)</label>
                <div><button type="submit" class="btn secondary" disabled={busy || !adoptAck}>Adopt updates</button></div>
              </form>
            </details>
          )}
          {host.kind === "remote" && (
            <div class="btn-row">
              <button type="button" class="btn secondary" disabled={busy} onClick={() => void run(() => op("patching.repin", { host_id: host.id }), "opsdesk-remote re-pinned.")}>Re-pin opsdesk-remote</button>
              {!removeOpen && <button type="button" class="btn danger" disabled={busy} onClick={() => setRemoveOpen(true)}>Remove from management</button>}
            </div>
          )}
          {removeOpen && (
            <form class="confirm" onSubmit={removeHost}>
              <strong>Stop managing {host.name}?</strong>
              <p class="muted">OpsDesk stops monitoring and patching {host.name}. Past history is kept, and its SSH key stays on the host. Type <span class="mono">{host.name}</span> to confirm.</p>
              <input value={removeConfirm} autoComplete="off" placeholder={host.name} onInput={(e) => setRemoveConfirm(e.currentTarget.value)} required />
              <div class="btn-row">
                <button type="submit" class="btn danger" disabled={busy || removeConfirm.trim() !== host.name}>{busy ? "Removing…" : "Remove from management"}</button>
                <button type="button" class="btn secondary" onClick={() => { setRemoveOpen(false); setRemoveConfirm(""); }}>Cancel</button>
              </div>
            </form>
          )}
        </section>
      )}
    </div>
  );
}
