// What can be done to one machine, used by both the detail pane and the right-click menu.
import { useEffect, useState } from "preact/hooks";
import { call, read } from "../../../src/api";
import { confirmed } from "../../../src/confirm-you";
import { bytes } from "../../../src/format";
import { ask } from "../../../src/modal";
import { RESTARTS_OPSDESK, stackRunNote } from "../../../src/views/updates/common";
import { kindWord, type OvServer } from "../../../src/views/updates/overview-types";
import { errText } from "../../pieces";
import { problem, question, quietly, say } from "./ui";
import { count, refreshStores } from "./util";

const AGREED = new Set(["driver", "feature"]); // Windows installs these only when ticked

/** Updates are paused: every change by hand then needs a reason. */
const why = (s: OvServer) => (s.freeze ? `Updates are paused${s.freeze.reason ? ` (${s.freeze.reason})` : ""}. Why do this anyway?` : undefined);

export function checkAgain(s: OvServer) {
  void quietly(() => call(s.is_windows ? "agent.updates_check" : "patching.refresh", { host_id: s.host_id }), `${s.name} was checked.`, refreshStores);
}

type Dryrun = {
  digest?: string;
  packages?: unknown[];
  removals?: { name: string }[];
  engine_packages?: string[];
  careful?: { notes: string[] };
  snapshot?: { text: string };
  predicted_reboot?: string[];
  restarts_opsdesk?: boolean;
};

function PlanWindow({ s, mode, close }: { s: OvServer; mode: "security" | "all"; close: () => void }) {
  const [plan, setPlan] = useState<Dryrun | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [engineAck, setEngineAck] = useState(false);
  const [reason, setReason] = useState("");
  useEffect(() => {
    read<{ plan: Dryrun }>("patching.dryrun", { host_id: s.host_id, mode }).then((r) => setPlan(r.plan), (e) => setError(errText(e)));
  }, []);
  const engine = plan?.engine_packages ?? [];
  const removals = plan?.removals ?? [];
  const ready = !!plan && !busy && (!engine.length || engineAck) && (!s.freeze || !!reason.trim());
  async function submit(e: Event) {
    e.preventDefault();
    if (!ready) return;
    setBusy(true);
    setError("");
    try {
      await confirmed(async () => {
        const r = await call<{ changed: string[] }>("patching.run", {
          host_id: s.host_id, mode, digest: plan!.digest || "", engine_ack: engineAck, override: s.freeze ? reason : "",
        });
        say(`Installed on ${s.name}. ${count(r.changed.length, "package")} changed.`);
      });
      await refreshStores();
      close();
    } catch (err) {
      setError(problem(err));
      setBusy(false);
    }
  }
  return (
    <form class="dk-form up-dlg" onSubmit={(e) => void submit(e)}>
      {!plan && !error && <p role="status">Working out what would change…</p>}
      {plan && (
        <>
          <p>{count((plan.packages ?? []).length, "package")} to install{removals.length ? `, ${count(removals.length, "removal")}: ${removals.map((r) => r.name).join(", ")}` : ""}.</p>
          {plan.restarts_opsdesk && <p class="up-warn">{RESTARTS_OPSDESK}</p>}
          {plan.snapshot && <p>{plan.snapshot.text}</p>}
          {!!plan.predicted_reboot?.length && <p>A restart will probably be needed afterwards: {plan.predicted_reboot.join(", ")}.</p>}
          {!!plan.careful?.notes.length && <p>Consequences: {plan.careful.notes.join("; ")}</p>}
        </>
      )}
      {engine.length > 0 && (
        <label class="up-check">
          <input type="checkbox" checked={engineAck} onChange={(e) => setEngineAck(e.currentTarget.checked)} /> Docker engine packages ({engine.join(", ")}) will restart the containers on this server
        </label>
      )}
      {s.freeze && (
        <label class="dk-field"><span>{why(s)}</span><input value={reason} maxLength={200} onInput={(e) => setReason(e.currentTarget.value)} /></label>
      )}
      {error && <p class="dk-err" role="alert">{error}</p>}
      <div class="dk-actions">
        <button type="submit" class="dk-btn primary" disabled={!ready}>{busy ? "Installing…" : `Install ${mode} updates now`}</button>
        <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function installLinux(s: OvServer, mode: "security" | "all") {
  void ask<void>(`The plan for ${s.name}: ${mode === "security" ? "security updates" : "all updates"}`, (close) => <PlanWindow s={s} mode={mode} close={() => close()} />);
}

function WindowsInstall({ s, mode, close }: { s: OvServer; mode: "security" | "all" | "chosen"; close: () => void }) {
  const choices = s.updates.filter((u) => !u.app_update);
  const [picked, setPicked] = useState(
    () => new Set(choices.filter((u) => (mode === "security" ? u.kind === "security" : mode === "all" && !AGREED.has(u.kind))).map((u) => u.id)),
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const chosen = choices.filter((u) => picked.has(u.id));
  const toggle = (id: string) =>
    setPicked((p) => {
      const next = new Set(p);
      if (!next.delete(id)) next.add(id);
      return next;
    });
  async function submit(e: Event) {
    e.preventDefault();
    if (!chosen.length) return;
    setBusy(true);
    setError("");
    try {
      await confirmed(() => call("agent.updates_install", { host_id: s.host_id, mode, ids: chosen.map((u) => u.id) }));
      say(`Windows update install sent to ${s.name}.`);
      await refreshStores();
      close();
    } catch (err) {
      setError(problem(err));
      setBusy(false);
    }
  }
  return (
    <form class="dk-form up-dlg" onSubmit={(e) => void submit(e)}>
      <p>Tick exactly what Windows should install. Drivers and feature updates start unticked. Windows never restarts this PC by itself.</p>
      {!choices.length && <p>No Windows updates are waiting on {s.name}.</p>}
      <ul class="up-choose">
        {choices.map((u) => (
          <li key={u.id}>
            <label class="up-check">
              <input type="checkbox" checked={picked.has(u.id)} onChange={() => toggle(u.id)} />
              <span>
                {u.title || u.kb || "Windows update"}
                <small>{[u.kb, kindWord(u.kind), AGREED.has(u.kind) ? "not agreed unless ticked" : ""].filter(Boolean).join(" · ")}</small>
              </span>
            </label>
          </li>
        ))}
      </ul>
      <p>{chosen.length ? `Will be installed (${chosen.length}): ${chosen.map((u) => u.kb || u.title || "Windows update").join(", ")}` : "Nothing is ticked yet."}</p>
      {error && <p class="dk-err" role="alert">{error}</p>}
      <div class="dk-actions">
        <button type="submit" class="dk-btn primary" disabled={busy || !chosen.length}>{busy ? "Starting…" : `Install ${count(chosen.length, "Windows update")}`}</button>
        <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function installWindows(s: OvServer, mode: "security" | "all" | "chosen") {
  void ask<void>(`Install Windows updates on ${s.name}`, (close) => <WindowsInstall s={s} mode={mode} close={() => close()} />);
}

function tonight(): number {
  const at = new Date();
  at.setHours(2, 0, 0, 0);
  if (at.getTime() <= Date.now() + 120000) at.setDate(at.getDate() + 1);
  return Math.min(86400, Math.max(30, Math.round((at.getTime() - Date.now()) / 1000)));
}

export function restartNow(s: OvServer, later = false) {
  const windows = s.is_windows;
  const pc = later ? "The PC restarts at about 02:00." : "The PC gets 2 minutes' notice.";
  question({
    title: later ? `Restart ${s.name} tonight?` : `Restart ${s.name} now?`,
    lead: windows
      ? `${pc} It can be cancelled at the PC or with Cancel planned restart.`
      : `Every service and container on it stops while it restarts.${s.is_local ? " OpsDesk runs on this server: OpsDesk and the VPN are away until it is up." : ""}`,
    typeName: s.name,
    reason: windows ? undefined : why(s),
    button: later ? "Restart tonight" : "Restart now",
    danger: true,
    run: async (v) => {
      if (windows) await call("agent.restart", { host_id: s.host_id, confirm: v.typed, delay: later ? tonight() : 120 });
      else await call("patching.reboot_now", { host_id: s.host_id, confirm: v.typed, override: v.reason });
      await refreshStores();
      return later ? `Restart planned for about 02:00 on ${s.name}.` : windows ? `Restart sent to ${s.name}.` : `${s.name} is restarting. This page shows when it is back.`;
    },
  });
}

export function restartAt(s: OvServer) {
  question({
    title: `Plan a restart of ${s.name}`,
    time: "Restart at",
    reason: why(s),
    button: "Plan the restart",
    run: async (v) => {
      await call("patching.reboot_schedule", { host_id: s.host_id, at_raw: v.when, override: v.reason });
      await refreshStores();
      return "Restart planned.";
    },
  });
}

export function cancelRestart(s: OvServer) {
  void quietly(() => call(s.is_windows ? "agent.cancel_power" : "patching.reboot_cancel", { host_id: s.host_id }), "Planned restart cancelled.", refreshStores);
}

export function updateStacks(s: OvServer, path = "", name = "") {
  const targets = path ? [path] : s.due_stacks.filter((st) => st.updates === "auto" && st.newer).map((st) => st.path);
  const single = path ? name || path.replace(/\/+$/, "").split("/").pop() || path : "";
  question({
    title: path ? `Update ${name}?` : `Update the containers on ${s.name}?`,
    lead: "Pulls newer images and recreates the containers. A stack rolls back if its health check fails.",
    reason: why(s),
    button: "Update containers",
    run: async (v) => {
      const r = await call("patching.stacks_run", { host_id: s.host_id, targets, override: v.reason });
      await refreshStores();
      return stackRunNote(r, single);
    },
  });
}

type Disk = { bytes?: number; images?: number; pct?: number };

export async function freeSpace(s: OvServer) {
  say("Checking old Docker images…");
  try {
    const d = (await read<{ disk?: Disk }>("healing.choices", { host_id: s.host_id })).disk ?? {};
    say("");
    const what = d.bytes ? `${bytes(Number(d.bytes))} could be cleared` : "There is nothing to clear right now";
    question({
      title: `Free up space on ${s.name}?`,
      lead: `${what}${d.images ? ` (${count(d.images, "old image")})` : ""}${typeof d.pct === "number" ? `. The disk is ${d.pct}% full.` : "."}`,
      button: "Clear old images",
      run: async () => {
        await call("patching.disk_clean", { host_id: s.host_id });
        await refreshStores();
        return "Old Docker images cleared.";
      },
    });
  } catch (e) {
    say(errText(e), true);
  }
}
