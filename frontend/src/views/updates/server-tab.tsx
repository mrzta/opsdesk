// The folded part of an opened server row: policy, restarts, stacks and who manages updates.
import { useEffect, useState } from "preact/hooks";
import { type DeviceUpdates, loadDeviceJobs, useDeviceDetail } from "../../device-store";
import { navigate } from "../../router";
import { load } from "../../store";
import { sayWarnings } from "../../modal";
import type { Device } from "../../types";
import { Status, errMessage, op } from "../network/common";
import { failText } from "../../crash";
import { usePveHosts } from "../proxmox/data";
import { policyToForm } from "./server-policy";
import { ServerUpdatesLeft } from "./server-left";
import { ServerUpdatesRight } from "./server-right";

/** Read only once it is unfolded: the rest of the row needs no second request. */
export function ServerChoices({ device, onActed, startOpen, overrideReason, acting }: {
  device: Device;
  onActed: () => void;
  startOpen: boolean;
  overrideReason: string; // the row's "Why update anyway?", '' outside a pause
  acting: boolean; // an action of the row is running
}) {
  const [open, setOpen] = useState(startOpen);
  useEffect(() => {
    if (startOpen) setOpen(true);
  }, [startOpen]);
  return (
    <details class="choices" open={open} onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>Policy, restarts and choices</summary>
      {open && <Loaded device={device} onActed={onActed} overrideReason={overrideReason} acting={acting} />}
    </details>
  );
}

function Loaded({ device, onActed, overrideReason, acting }: { device: Device; onActed: () => void; overrideReason: string; acting: boolean }) {
  const { detail, error, reload } = useDeviceDetail(device.id);
  if (!detail?.updates && error) return <p class="error" role="alert">{error} <button type="button" class="btn secondary" onClick={reload}>Try again</button></p>;
  return <Choices device={device} updates={detail?.updates ?? null} reload={() => (reload(), onActed())} overrideReason={overrideReason} acting={acting} />;
}

function Choices({
  device,
  updates,
  reload,
  overrideReason,
  acting,
}: {
  device: Device;
  updates: DeviceUpdates | null;
  reload: () => void;
  overrideReason: string;
  acting: boolean;
}) {
  const { hosts: pveHosts } = usePveHosts();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");

  const [rebootOpen, setRebootOpen] = useState(false);
  const [rebootConfirm, setRebootConfirm] = useState("");
  const [rebootAt, setRebootAt] = useState("");

  const [assignId, setAssignId] = useState(updates?.host.policy_id ?? "");
  const [wave, setWave] = useState(updates?.host.wave ?? "main");
  const [form, setForm] = useState<Record<string, string>>(updates ? policyToForm(updates) : {});
  const [ackLocalReboot, setAckLocalReboot] = useState(false);
  const [ackEngine, setAckEngine] = useState(false);
  const [adoptAck, setAdoptAck] = useState(false);

  const [removeOpen, setRemoveOpen] = useState(false);
  const [removeConfirm, setRemoveConfirm] = useState("");

  useEffect(() => {
    if (!updates) return;
    setAssignId(updates.host.policy_id);
    setWave(updates.host.wave || "main");
    setForm(policyToForm(updates));
  }, [updates?.host.id, updates?.host.policy_id, updates?.host.wave, updates?.checked]);

  const hostId = updates?.host.id ?? "";
  useEffect(() => {
    if (!updates || Date.now() / 1000 - updates.checked < 600) return;
    void checkUpdates();
  }, [hostId]);

  // An old result is refreshed quietly: when that fails, the row's first line already says why.
  async function checkUpdates() {
    if (!hostId) return;
    try {
      await op("patching.refresh", { host_id: hostId });
      await Promise.all([load(), loadDeviceJobs()]);
      reload();
    } catch (e) {
      console.warn("patching.refresh failed", failText(e));
    }
  }

  if (!updates) return <p class="muted">Loading updates…</p>;

  const { host, handmade } = updates;

  async function run<T>(fn: () => Promise<T>, done: string | ((r: T) => string)): Promise<T | undefined> {
    setBusy(true);
    setError("");
    setNote("");
    try {
      const r = await fn();
      await Promise.all([load(), loadDeviceJobs()]);
      reload();
      setNote(typeof done === "function" ? done(r) : done);
      return r;
    } catch (e) {
      setError(errMessage(e));
      return undefined;
    } finally {
      setBusy(false);
    }
  }

  async function removeHost(e: Event) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      sayWarnings((await op<{ warnings: string[] }>("patching.remove_host", { host_id: host.id, confirm: removeConfirm.trim() })).warnings);
      await load();
      navigate(device.vpn ? `/devices/${encodeURIComponent(device.vpn.name)}` : "/devices");
    } catch (err) {
      setError(errMessage(err));
    } finally {
      setBusy(false);
    }
  }

  function setField(key: string, value: string) {
    setForm((prev) => ({ ...prev, [key]: value }));
  }

  return (
    <div class="upd">
      <Status error={error} note={note} />
      {pveHosts?.some((h) => h.host_id === host.id) && (
        <div class="btn-row"><a class="btn secondary" href={`/app/devices/proxmox?host=${encodeURIComponent(host.id)}`}>Manage its guests</a></div>
      )}
      {handmade.present && !host.updates_owner && (
        <section class="card flow" aria-label="Existing update setup">
          <h2 class="ph-section">{host.name} already updates itself</h2>
          <p class="sub">Found existing setup for {handmade.os ? "OS updates" : ""}{handmade.os && handmade.docker ? " and " : ""}{handmade.docker ? "container updates" : ""}. Choose who manages updates from now on.</p>
          <div class="btn-row"><button type="button" class="btn secondary" disabled={busy} onClick={() => void run(() => op("patching.keep_own_updates", { host_id: host.id }), "Keeping host's own update setup.")}>Keep its own setup</button></div>
          <details>
            <summary>Let OpsDesk manage it instead</summary>
            <form class="net-form" onSubmit={(e) => { e.preventDefault(); void run(() => op("patching.adopt", { host_id: host.id, form, ack: adoptAck }), "OpsDesk now manages updates on this host."); }}>
              <p class="sub">Old files are backed up in <span class="mono">/var/backups/opsdesk-patching/</span> and removed. The OpsDesk policy settings shown here are written as they stand; settings from the old files are not converted. Nothing is installed or rebooted now.</p>
              <label class="check"><input type="checkbox" checked={adoptAck} onChange={(e) => setAdoptAck(e.currentTarget.checked)} required />Let OpsDesk manage updates on {host.name}</label>
              <div><button type="submit" class="btn" disabled={busy || !adoptAck}>Adopt updates</button></div>
            </form>
          </details>
        </section>
      )}
      <div class="upd-cols">
        <ServerUpdatesLeft device={device} updates={updates} busy={busy} overrideReason={overrideReason} run={run} />
        <ServerUpdatesRight
          device={device}
          updates={updates}
          busy={busy}
          acting={acting}
          rebootOpen={rebootOpen}
          setRebootOpen={setRebootOpen}
          rebootConfirm={rebootConfirm}
          setRebootConfirm={setRebootConfirm}
          rebootAt={rebootAt}
          setRebootAt={setRebootAt}
          assignId={assignId}
          setAssignId={setAssignId}
          wave={wave}
          setWave={setWave}
          form={form}
          setField={setField}
          ackLocalReboot={ackLocalReboot}
          setAckLocalReboot={setAckLocalReboot}
          ackEngine={ackEngine}
          setAckEngine={setAckEngine}
          adoptAck={adoptAck}
          setAdoptAck={setAdoptAck}
          removeOpen={removeOpen}
          setRemoveOpen={setRemoveOpen}
          removeConfirm={removeConfirm}
          setRemoveConfirm={setRemoveConfirm}
          overrideReason={overrideReason}
          run={run}
          removeHost={removeHost}
        />
      </div>
    </div>
  );
}
