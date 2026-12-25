// Schedule: the next 14 days, the pauses, and the rule each server follows.
import { useState } from "preact/hooks";
import { call } from "../../../src/api";
import { confirmed } from "../../../src/confirm-you";
import { ask } from "../../../src/modal";
import type { Device } from "../../../src/types";
import { dayWord, notPausedText, type PolicyRow, type Rollout } from "../../../src/views/updates/common";
import { deviceForHost } from "../../../src/views/updates/overview-types";
import { Menu, menuFor, problem, question, say, useRead, Wait, type MenuAt } from "./ui";
import { count, refreshStores, serverPath, show } from "./util";

const DAYS: Record<string, string> = { mon: "Monday", tue: "Tuesday", wed: "Wednesday", thu: "Thursday", fri: "Friday", sat: "Saturday", sun: "Sunday" };
const CONTAINERS: Record<string, string> = { auto: "update by themselves", notify: "you are told", manual: "when you say so", off: "left alone" };

function installs(p: PolicyRow): string {
  if (p.updates_owner === "host") return "The server updates itself";
  if (p.os_updates === "off") return "Nothing by itself";
  return `${p.os_updates === "security" ? "Security" : "All"} updates, ${p.window.start || "03:00"} to ${p.window.end || "05:00"}`;
}

function restarts(p: PolicyRow): string {
  if (p.updates_owner === "host" || p.os_updates === "off") return "Up to you";
  if (p.auto_reboot === "window") return "In the window, if needed";
  if (p.auto_reboot.startsWith("weekday:")) return `On ${DAYS[p.auto_reboot.slice(8)] ?? p.auto_reboot.slice(8)}, if needed`;
  return "No automatic restart";
}

function PauseWindow({ today, close }: { today: string; close: () => void }) {
  const [f, set] = useState({ start: today, end: today, reason: "" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function submit(e: Event) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      let left: string[] = [];
      await confirmed(async () => void (left = (await call<{ not_paused: string[] }>("patching.freeze_add", f)).not_paused));
      say(left.length ? `Pause saved. ${notPausedText(left)}` : "Pause saved.", left.length > 0);
      await refreshStores();
      close();
    } catch (err) {
      setError(problem(err));
      setBusy(false);
    }
  }
  return (
    <form class="dk-form up-dlg" onSubmit={(e) => void submit(e)}>
      <p>While paused, nothing is installed or restarted by itself. You can still update by hand by giving a reason.</p>
      <label class="dk-field"><span>From</span><input type="date" required value={f.start} onInput={(e) => set({ ...f, start: e.currentTarget.value })} /></label>
      <label class="dk-field"><span>To, inclusive</span><input type="date" required value={f.end} onInput={(e) => set({ ...f, end: e.currentTarget.value })} /></label>
      <label class="dk-field"><span>Why</span><input required maxLength={200} value={f.reason} onInput={(e) => set({ ...f, reason: e.currentTarget.value })} /></label>
      {error && <p class="dk-err" role="alert">{error}</p>}
      <div class="dk-actions">
        <button type="submit" class="dk-btn primary" disabled={busy}>Pause</button>
        <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function Schedule({ devices, rollout: d, error, reload }: { devices: Device[]; rollout: Rollout | null; error: string; reload: () => unknown }) {
  const policies = useRead<{ hosts: PolicyRow[] }>("patching.policies_fleet");
  const [menu, setMenu] = useState<MenuAt | null>(null);
  if (!d) return <Wait what="The schedule" error={error} retry={reload} />;
  const unpause = (id: number, start: string, end: string) =>
    question({
      title: `Remove the pause ${start} to ${end}?`,
      lead: "Servers get their own automatic updates back.",
      button: "Remove the pause",
      run: async () => {
        await call("patching.freeze_delete", { freeze_id: id });
        await refreshStores();
        return "Pause removed.";
      },
    });
  const planned = d.days.filter((x) => x.freeze || x.entries.length);
  const rows = policies.data?.hosts ?? [];
  const change = (host: string) => {
    const dev = deviceForHost(devices, host);
    if (dev) show(serverPath(dev.id, true));
  };
  return (
    <>
      <div class="up-head">
        <h2 class="ph-section">Pauses</h2>
        <span class="dk-muted">{d.active_freeze ? `Paused now, until ${d.active_freeze.end}` : "Not paused"}</span>
        <button type="button" class="dk-btn up-sm" onClick={() => void ask<void>("Pause updates", (close) => <PauseWindow today={d.today} close={() => close()} />)}>Pause updates…</button>
      </div>
      {!!d.not_paused?.length && <p class="up-warn" role="alert">{notPausedText(d.not_paused)}</p>}
      {d.freezes.map((x) => (
        <div class="up-line" key={x.id} onKeyDown={(e) => e.key === "Delete" && unpause(x.id, x.start, x.end)}>
          <span class="up-when">{x.start} to {x.end}</span>
          <span class="up-cut" title={x.reason}>{x.reason}{d.active_freeze?.id === x.id ? " · paused now" : ""}</span>
          <button type="button" class="dk-btn up-sm" onClick={() => unpause(x.id, x.start, x.end)}>Remove…</button>
        </div>
      ))}

      <h2 class="ph-section">Rules</h2>
      {!policies.data ? (
        <Wait what="The rules" error={policies.error} retry={policies.reload} />
      ) : !rows.length ? (
        <p class="dk-muted">No managed servers yet.</p>
      ) : (
        <div class="up-tablebox">
          <table class="up-table up-t-schedule">
            <thead><tr><th>Server</th><th>Policy</th><th>Installs by itself</th><th>Restarts</th><th>Containers</th><th>Update all</th><th /></tr></thead>
            <tbody>
              {[...rows].sort((a, b) => a.policy_name.localeCompare(b.policy_name) || a.host_name.localeCompare(b.host_name)).map((p) => {
                const own = p.updates_owner === "host";
                return (
                  <tr key={p.host_id} onContextMenu={menuFor(setMenu, () => [{ label: "Change the rule", run: () => change(p.host_id), off: !deviceForHost(devices, p.host_id) }])}>
                    <td title={p.host_name}>{p.host_name}</td>
                    <td data-label="Policy" title={p.policy_name}>{own ? "Its own" : p.policy_name}</td>
                    <td data-label="Installs by itself" title={installs(p)}>{installs(p)}</td>
                    <td data-label="Restarts" title={restarts(p)}>{restarts(p)}</td>
                    <td data-label="Containers">{own ? "" : CONTAINERS[p.stacks_mode] ?? ""}</td>
                    <td data-label="Update all">{p.kind === "remote" ? (p.wave === "canary" ? "First" : "With the rest") : "This server"}</td>
                    <td class="up-t-actions">{deviceForHost(devices, p.host_id) && <button type="button" class="dk-link" onClick={() => change(p.host_id)}>Change</button>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <h2 class="ph-section">Next 14 days</h2>
      {!planned.length && <p class="dk-muted">Nothing is planned: no server has automatic updates in this time.</p>}
      {planned.map((x) => (
        <div class="up-line" key={x.date}>
          <span class="up-when">{dayWord(x.date, d.today)}</span>
          <span class="up-cut" title={x.entries.map((i) => `${i.time} ${i.text}`).join("\n")}>
            {x.entries.length ? x.entries.map((i) => `${i.time} ${i.text}`).join(" · ") : "Paused"}
          </span>
          <span class="dk-muted">{x.freeze ? "Paused" : count(x.entries.length, "entry", "entries")}</span>
        </div>
      ))}
      {menu && <Menu at={menu} close={() => setMenu(null)} />}
    </>
  );
}
