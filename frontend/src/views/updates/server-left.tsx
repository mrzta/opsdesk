// Container stacks (with their automatic switch), held packages and the past run logs of one server.
import type { DeviceUpdates } from "../../device-store";
import type { Device } from "../../types";
import { Confirm, op } from "../network/common";
import { stackRunNote } from "./common";
import type { ServerRun } from "./server-types";

export function ServerUpdatesLeft({
  device,
  updates,
  busy,
  overrideReason,
  run,
}: {
  device: Device;
  updates: DeviceUpdates;
  busy: boolean;
  overrideReason: string;
  run: ServerRun;
}) {
  const { host, stacks, holds, freeze } = updates;
  const dueStacks = stacks.filter((s) => s.updates === "auto" && s.newer);

  return (
    <div class="upd-col">
      {stacks.length > 0 && <section class="choice" aria-label="Container stacks">
        <div class="head">
          <h2 class="ph-section">Container stacks</h2>
          {dueStacks.length > 0 && (
            <Confirm label={`Update ${dueStacks.length} due stack${dueStacks.length === 1 ? "" : "s"}`} title={`Update ${dueStacks.length} container stacks on ${host.name}?`} confirmLabel="Update stacks" busy={busy} onConfirm={async () => { await run(() => op("patching.stacks_run", { host_id: host.id, targets: dueStacks.map((s) => s.path), override: freeze ? overrideReason : "" }), (r) => stackRunNote(r)); }}>
              Pulls newer images and recreates containers for each due stack (rolls back automatically if health checks fail).
            </Confirm>
          )}
        </div>
          <ul class="list">
            {stacks.map((st) => (
              <li class="att-row" key={st.path}>
                <span class="who"><strong>{st.name} <span class="mono sub">{st.path}</span></strong><span class="sub">{st.newer ? "Newer image available" : "Up to date"}{st.updates === "self" ? " · updates itself" : st.locked ? ` · locked: ${st.locked}` : ""}</span></span>
                <span class="btn-row">
                  {st.updates === "auto" && st.newer && (
                    <Confirm label="Update now" title={`Update ${st.name}?`} confirmLabel="Update" secondary busy={busy} onConfirm={async () => { await run(() => op("patching.stacks_run", { host_id: host.id, targets: [st.path], override: freeze ? overrideReason : "" }), (r) => stackRunNote(r, st.name)); }}>
                      Pulls newer images and restarts containers in {st.path}.
                    </Confirm>
                  )}
                  {st.updates !== "self" && !st.locked && (
                    <button type="button" class="btn secondary" disabled={busy} onClick={() => void run(() => op("patching.stack_auto", { host_id: host.id, path: st.path, auto: st.updates !== "auto" }), st.updates === "auto" ? `${st.name} set to manual.` : `${st.name} set to auto-update.`)}>
                      {st.updates === "auto" ? "Auto: on" : "Auto: off"}
                    </button>
                  )}
                </span>
              </li>
            ))}
          </ul>
      </section>}

      {holds.length > 0 && (
        <section class="choice" aria-label="Held packages">
          <h2 class="ph-section">Held packages</h2>
          <ul class="list">{holds.map((h) => <li class="row static" key={h.name}><span class="mono">{h.name}</span><span class="sub">Held back from updates. OpsDesk releases it at its next check.</span></li>)}</ul>
        </section>
      )}
      <p class="past"><a href={`/app/activity?cat=updates&device=${encodeURIComponent(device.id)}`}>Past updates and their logs →</a></p>
    </div>
  );
}
