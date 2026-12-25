// The windows that carry out the dangerous guest actions: power, roll back and delete.
// Each says what will happen in plain words and asks for the guest's name when OpsDesk runs on it.
import { useState } from "preact/hooks";
import { call } from "../../api";
import { ask } from "../../modal";
import { failText } from "../../crash";
import type { GuestRef } from "./data";
import { Check, Field, Status, useSubmit } from "./bits";

const POWER_WORD: Record<string, string> = {
  start: "Start", shutdown: "Shut down", reboot: "Restart", stop: "Force stop",
  suspend: "Pause", resume: "Resume", reset: "Force reset",
};

const POWER_SAY: Record<string, string> = {
  start: "It starts.",
  shutdown: "Proxmox asks the guest to shut down cleanly.",
  reboot: "Proxmox asks the guest to restart.",
  stop: "Pulls the plug; unsaved work in the guest is lost.",
  suspend: "Freezes the virtual machine in memory until it is resumed.",
  resume: "It continues where it stopped.",
  reset: "Force resets the virtual machine; unsaved work is lost.",
};

function PowerForm({ g, action, close, onDone }: { g: GuestRef; action: string; close: () => void; onDone?: () => void }) {
  const [typed, setTyped] = useState("");
  const { busy, error, submit } = useSubmit(close, onDone);
  const needName = g.thisServer;
  const word = POWER_WORD[action] ?? action;
  return (
    <form
      class="dk-form"
      onSubmit={(e) => {
        e.preventDefault();
        void submit(() => call("proxmox.power", {
          host_id: g.hostId, node: g.node, kind: g.kind, vmid: g.vmid, action,
          confirm: needName ? typed.trim() : "",
        }));
      }}
    >
      <p>{POWER_SAY[action]}{g.thisServer ? " This guest runs OpsDesk and WireGuard: every session drops until it is back." : ""}</p>
      {needName && (
        <Field label={`Type ${g.name} to confirm`}>
          <input value={typed} onInput={(e) => setTyped(e.currentTarget.value)} autoComplete="off" spellcheck={false} placeholder={g.name} />
        </Field>
      )}
      <Status error={error} note="" />
      <div class="dk-actions">
        <button type="submit" class={`dk-btn ${action === "stop" || action === "reset" ? "danger" : "primary"}`} disabled={busy || (needName && typed.trim() !== g.name)}>
          {busy ? "Working…" : word}
        </button>
        <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function openPower(g: GuestRef, action: string, onDone?: () => void) {
  void ask<void>(`${POWER_WORD[action] ?? action} ${g.name}?`, (close) => (
    <PowerForm g={g} action={action} close={() => close()} onDone={onDone} />
  ), true);
}

function DeleteForm({ g, close, onDone }: { g: GuestRef; close: () => void; onDone?: () => void }) {
  const [typed, setTyped] = useState("");
  const [also, setAlso] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const stopped = g.status === "stopped";
  async function run(fn: () => Promise<unknown>) {
    setBusy(true);
    setError("");
    try {
      await fn();
      close();
      onDone?.();
    } catch (e) {
      setError(failText(e));
      setBusy(false);
    }
  }
  return (
    <div class="dk-form">
      <p>This deletes {g.name}'s disks, its snapshots and its schedule entries. Backups stay.</p>
      {!stopped ? (
        <>
          <p class="px-warn">It must be stopped before it can be deleted.</p>
          <div class="dk-actions">
            <button type="button" class="dk-btn" disabled={busy} onClick={() => void run(() => call("proxmox.power", {
              host_id: g.hostId, node: g.node, kind: g.kind, vmid: g.vmid, action: "shutdown",
            }))}>{busy ? "Stopping…" : "Shut down first"}</button>
            <button type="button" class="dk-btn" onClick={close}>Close</button>
          </div>
        </>
      ) : (
        <>
          <Field label={`Type ${g.name} to confirm`}>
            <input value={typed} onInput={(e) => setTyped(e.currentTarget.value)} autoComplete="off" spellcheck={false} placeholder={g.name} />
          </Field>
          {g.machine && (
            <Check checked={also} onChange={setAlso}>
              Also remove {g.machine} from OpsDesk and the VPN. Its VPN profile is deleted for good.
            </Check>
          )}
          <Status error={error} note="" />
          <div class="dk-actions">
            <button type="button" class="dk-btn danger" disabled={busy || typed.trim() !== g.name} onClick={() => void run(() => call("proxmox.delete", {
              host_id: g.hostId, node: g.node, kind: g.kind, vmid: g.vmid, confirm: typed.trim(), also_remove: also ? g.machine : "",
            }))}>{busy ? "Starting…" : "Delete"}</button>
            <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
          </div>
        </>
      )}
      {!stopped && error && <p class="dk-err" role="alert">{error}</p>}
    </div>
  );
}

export function openDelete(g: GuestRef, onDone?: () => void) {
  void ask<void>(`Delete ${g.name}?`, (close) => <DeleteForm g={g} close={() => close()} onDone={onDone} />, true);
}

function RollbackForm({ g, snap, close, onDone }: { g: GuestRef; snap: string; close: () => void; onDone?: () => void }) {
  const [typed, setTyped] = useState("");
  const { busy, error, submit } = useSubmit(close, onDone);
  return (
    <form
      class="dk-form"
      onSubmit={(e) => {
        e.preventDefault();
        void submit(() => call("proxmox.rollback", { host_id: g.hostId, node: g.node, kind: g.kind, vmid: g.vmid, name: snap, confirm: typed.trim() }));
      }}
    >
      <p>Everything written in {g.name} after <span class="px-mono">{snap}</span> is lost and the guest restarts.</p>
      <Field label={`Type ${g.name} to confirm`}>
        <input value={typed} onInput={(e) => setTyped(e.currentTarget.value)} autoComplete="off" spellcheck={false} placeholder={g.name} />
      </Field>
      <Status error={error} note="" />
      <div class="dk-actions">
        <button type="submit" class="dk-btn danger" disabled={busy || typed.trim() !== g.name}>{busy ? "Rolling back…" : "Roll back"}</button>
        <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function openRollback(g: GuestRef, snap: string, onDone?: () => void) {
  void ask<void>(`Roll back to ${snap}?`, (close) => <RollbackForm g={g} snap={snap} close={() => close()} onDone={onDone} />, true);
}
