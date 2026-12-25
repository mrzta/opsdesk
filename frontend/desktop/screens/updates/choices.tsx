// The rarer choices of one server: container stacks, held packages, policy, wave, adoption, management.
import { useEffect, useState } from "preact/hooks";
import { call } from "../../../src/api";
import { sayWarnings } from "../../../src/modal";
import { useDeviceDetail, type DeviceUpdates } from "../../../src/device-store";
import { navigate } from "../../../src/router";
import type { Device } from "../../../src/types";
import type { OvServer } from "../../../src/views/updates/overview-types";
import { policyToForm } from "../../../src/views/updates/server-policy";
import { openPage } from "../../nav";
import { updateStacks } from "./actions";
import { Proxmox } from "./proxmox";
import { question, quietly, Wait } from "./ui";
import { refreshStores } from "./util";

export type Run = (operation: string, input: Record<string, unknown>, done: string) => void;

export function Choices({ device, server, open: start }: { device: Device; server: OvServer; open: boolean }) {
  const [open, setOpen] = useState(start);
  useEffect(() => void (start && setOpen(true)), [start]);
  return (
    <>
      <div>
        <button type="button" class="dk-btn up-sm" aria-expanded={open} onClick={() => setOpen(!open)}>{open ? "Hide" : "Show"} policy and choices</button>
      </div>
      {open && <Loaded device={device} server={server} />}
    </>
  );
}

function Loaded({ device, server }: { device: Device; server: OvServer }) {
  const { detail, error, reload } = useDeviceDetail(device.id);
  useEffect(() => {
    addEventListener("up:changed", reload);
    return () => removeEventListener("up:changed", reload);
  });
  const old = !!detail?.updates && Date.now() / 1000 - detail.updates.checked >= 600;
  useEffect(() => {
    if (old) void call("patching.refresh", { host_id: server.host_id }).then(refreshStores, () => {}); // the row already says why
  }, [server.host_id, old]);
  if (!detail?.updates) return <Wait what="The choices" error={error} retry={reload} />;
  const u = detail.updates;
  return <Body key={`${u.host.id} ${u.host.policy_id} ${u.host.wave} ${u.checked}`} device={device} server={server} u={u} />;
}

function Body({ device, server, u }: { device: Device; server: OvServer; u: DeviceUpdates }) {
  const { host, stacks, holds, handmade, policy } = u;
  const [form, setForm] = useState<Record<string, string>>(() => policyToForm(u));
  const [assign, setAssign] = useState(host.policy_id);
  const [wave, setWave] = useState(host.wave || "main");
  const [ackReboot, setAckReboot] = useState(false);
  const [ackEngine, setAckEngine] = useState(false);
  const run: Run = (operation, input, done) => void quietly(() => call(operation, input), done, refreshStores);
  const field = (key: string) => ({
    value: form[key] ?? "",
    onInput: (e: Event) => setForm({ ...form, [key]: (e.target as HTMLInputElement).value }),
  });
  const adopt = () =>
    question({
      title: `Let OpsDesk manage updates on ${host.name}?`,
      lead: "Old files are backed up in /var/backups/opsdesk-patching/ and removed. The OpsDesk policy settings shown on this screen are written as they stand; settings from the old files are not converted. Nothing is installed or restarted now.",
      tick: `Let OpsDesk manage updates on ${host.name}`,
      button: "Adopt updates",
      run: async (v) => {
        await call("patching.adopt", { host_id: host.id, form, ack: v.ticked });
        await refreshStores();
        return "OpsDesk now manages updates on this server.";
      },
    });
  const remove = () =>
    question({
      title: `Stop managing ${host.name}?`,
      lead: `OpsDesk stops monitoring and patching ${host.name}. Past history is kept, and its SSH key stays on the server.`,
      typeName: host.name,
      button: "Remove from management",
      danger: true,
      run: async (v) => {
        sayWarnings((await call<{ warnings: string[] }>("patching.remove_host", { host_id: host.id, confirm: v.typed })).warnings);
        await refreshStores();
        navigate(device.vpn ? `/devices/${encodeURIComponent(device.vpn.name)}` : "/updates");
        return `${host.name} is no longer managed.`;
      },
    });
  return (
    <>
      {handmade.present && (
        <>
          <p>
            {host.updates_owner
              ? "This server had its own update setup."
              : `${host.name} already updates itself (${[handmade.os && "system updates", handmade.docker && "container updates"].filter(Boolean).join(" and ")}). Choose who manages updates from now on.`}
          </p>
          <div class="up-acts">
            {!host.updates_owner && (
              <button type="button" class="dk-btn up-sm" onClick={() => run("patching.keep_own_updates", { host_id: host.id }, "Keeping the server's own update setup.")}>Keep its own setup</button>
            )}
            <button type="button" class="dk-btn up-sm" onClick={adopt}>Let OpsDesk manage it…</button>
          </div>
        </>
      )}
      {stacks.length > 0 && <h2 class="ph-section">Container stacks</h2>}
      {stacks.map((st) => (
        <div class="up-line" key={st.path}>
          <span class="up-cut" title={st.path}>{st.name} <small>{st.path}</small></span>
          <span class="dk-muted">{st.newer ? "Newer image" : "Up to date"}{st.updates === "self" ? " · updates itself" : st.locked ? ` · locked: ${st.locked}` : ""}</span>
          {st.updates === "auto" && st.newer && <button type="button" class="dk-btn up-sm" onClick={() => updateStacks(server, st.path, st.name)}>Update…</button>}
          {st.updates !== "self" && !st.locked && (
            <label class="up-check">
              <input
                type="checkbox"
                checked={st.updates === "auto"}
                onChange={() => run("patching.stack_auto", { host_id: host.id, path: st.path, auto: st.updates !== "auto" }, `${st.name} set to ${st.updates === "auto" ? "manual" : "automatic"}.`)}
              />{" "}
              Automatic
            </label>
          )}
        </div>
      ))}
      {holds.length > 0 && <p class="dk-muted">Held back from updates until the next check: {holds.map((h) => h.name).join(", ")}</p>}

      <h2 class="ph-section">Policy</h2>
      <p class="dk-muted">
        Current: {policy.name || "default"}, {policy.os_updates || "all"} updates{policy.window?.start ? ` (${policy.window.start} to ${policy.window.end})` : ""}
        {u.next_run ? `, next window ${new Date(u.next_run * 1000).toLocaleString()}` : ""}
      </p>
      <div class="up-acts">
        <select aria-label="Assigned policy" value={assign} onChange={(e) => setAssign(e.currentTarget.value)}>
          {u.all_policies.map((p) => <option key={p.id} value={p.id}>{p.name}{p.is_default ? " (default)" : ""}</option>)}
        </select>
        <button type="button" class="dk-btn up-sm" onClick={() => run("patching.policy_assign", { host_id: host.id, policy_id: assign }, "Policy assigned.")}>Assign and apply</button>
        {host.kind === "remote" && (
          <>
            <select aria-label="Update all wave" value={wave} onChange={(e) => setWave(e.currentTarget.value)}>
              <option value="main">Update all: with the rest</option>
              <option value="canary">Update all: first</option>
            </select>
            <button type="button" class="dk-btn up-sm" onClick={() => run("patching.wave_set", { host_id: host.id, wave }, "Update wave saved.")}>Save wave</button>
          </>
        )}
      </div>
      <details>
        <summary>Edit policy settings</summary>
        <form
          class="up-form"
          onSubmit={(e) => {
            e.preventDefault();
            run("patching.policy_save", { host_id: host.id, form, ack_local_reboot: ackReboot, ack_engine: ackEngine }, "Policy saved and written to the server.");
          }}
        >
          <label>Policy name<input {...field("name")} /></label>
          <label>System updates<select {...field("os_updates")}><option value="off">Off</option><option value="security">Security only</option><option value="all">All updates</option></select></label>
          <label>Window start<input type="time" {...field("window_start")} /></label>
          <label>Window end<input type="time" {...field("window_end")} /></label>
          <label>Automatic restart<select {...field("auto_reboot")}><option value="never">Never</option><option value="window">In the window when required</option><option value="weekday">On a chosen weekday</option></select></label>
          {form.auto_reboot === "weekday" && (
            <label>Restart weekday<select {...field("reboot_weekday")}>{["mon", "tue", "wed", "thu", "fri", "sat", "sun"].map((d) => <option key={d} value={d}>{d.toUpperCase()}</option>)}</select></label>
          )}
          <label>Excluded packages<input placeholder="docker-ce, containerd.io" {...field("excluded_packages")} /></label>
          <label>Container stacks<select {...field("stacks_mode")}><option value="auto">Update automatically</option><option value="notify">Notify only</option><option value="manual">Manual only</option><option value="off">Off</option></select></label>
          <label>Stack folder<input {...field("stacks_root")} /></label>
          <label>Protected stacks<input {...field("stacks_protected")} /></label>
          <label>Notices<select {...field("notify_mode")}><option value="alerts">Alert destinations</option><option value="topic">Own ntfy topic</option><option value="none">None (record only)</option></select></label>
          {form.notify_mode === "topic" && <label>ntfy topic<input required {...field("notify_topic")} /></label>}
          {device.this_server && form.auto_reboot !== "never" && (
            <label class="up-check"><input type="checkbox" checked={ackReboot} onChange={(e) => setAckReboot(e.currentTarget.checked)} /> An automatic restart of this server drops every VPN session</label>
          )}
          {u.engine_excluded.length > 0 && (
            <label class="up-check"><input type="checkbox" checked={ackEngine} onChange={(e) => setAckEngine(e.currentTarget.checked)} /> Remove Docker engine exclusions if edited above</label>
          )}
          <button type="submit" class="dk-btn up-sm">Save policy</button>
        </form>
      </details>

      <Proxmox u={u} run={run} />

      <h2 class="ph-section">Management</h2>
      <div class="up-acts">
        <button type="button" class="dk-link" onClick={() => openPage(`/devices/proxmox?host=${encodeURIComponent(host.id)}`)}>Proxmox guests</button>
        {host.kind === "remote" && <button type="button" class="dk-btn up-sm" onClick={() => run("patching.repin", { host_id: host.id }, "opsdesk-remote re-pinned.")}>Re-pin opsdesk-remote</button>}
        {host.kind === "remote" && <button type="button" class="dk-btn up-sm danger" onClick={remove}>Remove from management…</button>}
      </div>
    </>
  );
}
