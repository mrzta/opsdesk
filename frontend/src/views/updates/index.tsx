// Updates: every managed server in one place. Tabs (links, so back and reload work): what waits,
// security, the schedule with its rules, and what was done. "Update all" (plan, progress, stop) opens
// above them. One server is its opened row: /updates?server=<id>.
import { usePoll } from "../../poll";
import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { read } from "../../api";
import { ago } from "../../format";
import { decode } from "../../router";
import { load as loadStore, useDevices, useTick } from "../../store";
import { Skeleton } from "../../ui";
import { PageHead } from "../../page-head";
import { PanelError } from "../dash/bits";
import { Confirm, Status, errMessage, op } from "../network/common";
import { ACTIVE_JOB, type Rollout, checkEvery, fleetStatus, managed, useRun, waitingCount } from "./common";
import { HistoryTab } from "./history";
import { RulesTab } from "./rules";
import { ScheduleTab } from "./schedule";
import { OverviewTab } from "./overview";
import { SecurityServerView } from "../security/server";

type Runner = ReturnType<typeof useRun>["run"];

const JOB_TITLE: Record<string, string> = {
  running: "Updating servers",
  soaking: "First servers updated; watching them before the rest",
  waiting: "The rest are waiting for their update window",
  interrupted: "Stopped when OpsDesk restarted",
};

function JobPanel({ job, busy, run, note }: { job: NonNullable<Rollout["job"]>; busy: boolean; run: Runner; note: ComponentChildren }) {
  const active = ACTIVE_JOB.includes(job.status);
  return (
    <section class="pn" aria-label="Update all progress" aria-live="polite">
      <div class="pn-h">
        <h2 class="ph-section">{JOB_TITLE[job.status] ?? "Update all stopped"}</h2>
        <span class="s">
          {job.mode === "security" ? "Security updates" : "All updates"}{job.reboot ? ", then restarts" : ""} · started {ago(job.started)}
        </span>
      </div>
      <div class="pb">
        {job.soak_until ? <p class="s">The rest start {new Date(job.soak_until * 1000).toLocaleString()} if these stay healthy.</p> : null}
        {job.error && <p class="error" role="alert">{job.error}</p>}
        <ul class="rows">
          {[...(job.hosts ?? []), ...(job.reboots ?? []).map((r) => ({ ...r, step: `restart ${r.step}` }))].map((h) => (
            <li>
              <span class="two"><strong>{h.name}</strong>{h.detail && <small>{h.detail}</small>}</span>
              <span class="s">{h.wave === "canary" ? "first · " : ""}{h.step}</span>
            </li>
          ))}
        </ul>
        {active && (
          <div class="acts">
            {job.status !== "running" && (
              <Confirm label="Update the rest now" title="Skip the wait and update the rest now?" confirmLabel="Update now" busy={busy} onConfirm={async () => void (await run(() => op("patching.update_all_main_now"), "Started."))}>
                This also ignores their update windows and any pause on updates.
              </Confirm>
            )}
            <button type="button" class="bt" disabled={busy} onClick={() => void run(() => op("patching.update_all_cancel"), "Stopping after the current server.")}>Stop</button>
          </div>
        )}
        {note}
      </div>
    </section>
  );
}

function PlanPanel({ d, mode, setMode, reboot, setReboot, busy, run, onClose }: {
  d: Rollout; mode: string; setMode: (m: string) => void; reboot: boolean; setReboot: (r: boolean) => void; busy: boolean; run: Runner; onClose: () => void;
}) {
  const [reason, setReason] = useState("");
  const head = useRef<HTMLHeadingElement>(null);
  useEffect(() => head.current?.focus(), []);
  const waves = d.plan.waves ?? [];
  const start = async () => {
    const r = await run(() => op("patching.update_all", { mode, reboot, override: reason }), "Started. One server at a time.");
    if (r) onClose();
  };
  return (
    <section class="pn" id="update-all" aria-label="Update all">
      <div class="pn-h">
        <h2 class="ph-section" ref={head} tabIndex={-1}>Update all servers</h2>
        <span class="top-r">
          <div class="mseg" role="group" aria-label="Which updates">
            <button type="button" aria-pressed={mode === "all"} onClick={() => setMode("all")}>All updates</button>
            <button type="button" aria-pressed={mode === "security"} onClick={() => setMode("security")}>Security updates</button>
          </div>
          <label class="check"><input id="ua-reboot" type="checkbox" checked={reboot} onChange={(e) => setReboot(e.currentTarget.checked)} /> Restart servers that need it</label>
        </span>
      </div>
      <div class="pb">
        {d.plan.error && <p class="error" role="alert">{d.plan.error}</p>}
        {!d.plan.error && !waves.length && <p class="s">Nothing to update{reboot ? " or restart" : ""}.</p>}
        {waves.map((w) => (
          <>
            <h2 class="ph-section">{w.name === "canary" ? "First" : waves.length > 1 ? `Then, after ${d.plan.soak_hours} hours, each in its update window` : "In this order"}</h2>
            <ul class="rows">
              {w.hosts.map((h) => (
                <li>
                  <span class="two">
                    <strong>{h.name}</strong>
                    {!!h.why?.length && <small>{h.why.join("; ")}</small>}
                    {h.reboot && !!h.loses_mounts?.length && <small>Its restart interrupts shares on {h.loses_mounts.join(", ")}; they are remounted when it is back.</small>}
                    {h.reboot && !!h.stops_guests?.length && <small>Its restart stops {h.stops_guests.join(", ")}.</small>}
                  </span>
                  <span class="s">{[h.update && "update", h.reboot && "restart"].filter(Boolean).join(" + ")}</span>
                </li>
              ))}
            </ul>
          </>
        ))}
        <form class="flow" onSubmit={(e) => (e.preventDefault(), void start())}>
          {waves.length > 0 && d.active_freeze && (
            <label class="field">
              <span>Updates are paused until {d.active_freeze.end} ({d.active_freeze.reason}). Why update anyway?</span>
              <input id="ua-reason" required maxLength={200} value={reason} onInput={(e) => setReason(e.currentTarget.value)} />
            </label>
          )}
          {waves.length > 0 && <p class="s">One server at a time.{waves.length > 1 ? " If one of the first fails, the rest are not started and you get an alert." : ""}</p>}
          <div class="acts">
            {waves.length > 0 && <button class="bt go" type="submit" disabled={busy}>Start</button>}
            <button class="bt" type="button" onClick={onClose}>Close</button>
          </div>
        </form>
      </div>
    </section>
  );
}

function FleetView({ part }: { part: string }) {
  const { devices, loaded: devicesLoaded } = useDevices();
  const [mode, setMode] = useState("all");
  const [reboot, setReboot] = useState(false);
  const [planOpen, setPlanOpen] = useState(false);
  const [d, setD] = useState<Rollout | null>(null);
  const [error, setError] = useState("");
  const load = () => read<Rollout>("patching.rollout", { mode, reboot }).then((r) => (setD(r), setError("")), (e) => setError(errMessage(e)));
  const act = useRun(load);
  const jobNote = useRun(load);
  const running = !!d?.job && ACTIVE_JOB.includes(d.job.status);
  useTick(15);
  useEffect(() => void load(), [mode, reboot]);
  usePoll(load, running || !!d?.not_paused?.length, running ? 5000 : 30000, false);
  const servers = managed(devices);
  const w = waitingCount(devices);
  const head = devicesLoaded ? fleetStatus(devices) : undefined;
  const checkAll = () => act.run(() => checkEvery(servers, (host_id) => op("patching.refresh", { host_id }), () => Promise.all([loadStore(), load()])), "Checked every server.");
  const here = ["", "schedule", "history"].includes(part) ? part : "";
  const tabs = [
    { label: "Updates", href: "/app/updates", on: here === "", count: w.servers || undefined },
    { label: "Schedule", href: "/app/updates/schedule", on: here === "schedule" },
    { label: "History", href: "/app/updates/history", on: here === "history" },
  ];
  return (
    <div class="board up updates-page">
      <PageHead
        title="Updates"
        status={head?.text}
        tone={head?.tone}
        tabs={tabs}
        actions={(
          <>
            <button type="button" class="bt" disabled={act.busy || !servers.length} onClick={() => void checkAll()}>{act.busy ? "Checking…" : "Check all"}</button>
            <button type="button" class="bt go" disabled={!servers.length || running} aria-expanded={planOpen && !running} onClick={() => (setPlanOpen(true), setMode("all"))}>Update all…</button>
          </>
        )}
      />
      <div class="updates-body">
        <Status error={act.error} note={act.note} />
        {error && <PanelError what="Updates" message={error} retry={() => void load()} />}
        {!d && !error && <Skeleton />}
        {d?.job && <JobPanel job={d.job} busy={jobNote.busy} run={jobNote.run} note={<Status error={jobNote.error} note={jobNote.note} />} />}
        {d && planOpen && !running && <PlanPanel d={d} mode={mode} setMode={setMode} reboot={reboot} setReboot={setReboot} busy={act.busy} run={act.run} onClose={() => setPlanOpen(false)} />}
        {here === "" && <OverviewTab />}
        {here === "schedule" && (
          <>
            {d && <ScheduleTab d={d} reload={load} />}
            <RulesTab servers={servers} />
          </>
        )}
        {here === "history" && <HistoryTab />}
        <p class="s"><a href="/app/updates/security">Weaknesses are on Security</a></p>
      </div>
    </div>
  );
}

export function UpdatesView({ path }: { path: string }) {
  const rest = path.slice("/updates".length).split("/").filter(Boolean).map(decode);
  if (rest[0] === "security" && rest[1]) return <SecurityServerView hostId={rest[1]} key={rest[1]} />;
  return <FleetView part={rest[0] ?? ""} />;
}
