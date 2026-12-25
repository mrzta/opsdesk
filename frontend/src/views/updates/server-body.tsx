// The opened server row: today's actions and plan, extended with the full package table and old-code lists.
// Everything comes from the one overview read, so opening a row needs no second request.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { removeMachine } from "../../remove-machine";
import { useHostJobs } from "../../device-store";
import { ago, bytes } from "../../format";
import type { Device } from "../../types";
import { Explain } from "../ask/explain";
import type { CvesResult } from "./cves";
import type { AutoAction } from "./overview";
import { Confirm, Status, errMessage, op } from "../network/common";
import { useSearch } from "../../router";
import { RESTARTS_OPSDESK, plural, stackRunNote, useRun } from "./common";
import { ServerChoices } from "./server-tab";
import type { OvServer } from "./overview-types";
import {
  AutoCard,
  ContainersCard,
  CveCard,
  LastInstallsCard,
  OldCode,
  PackageTable,
  SafeCopyCard,
  SystemCard,
  WindowsBody,
} from "./server-parts";

type DryrunPlan = {
  digest?: string;
  packages?: { name?: string }[];
  removals?: { name: string }[];
  engine_packages?: string[];
  careful?: { notes: string[] };
  snapshot?: { will: boolean; text: string };
  predicted_reboot?: string[];
  restarts_opsdesk?: boolean;
};
type DiskPreview = { mount?: string; bytes?: number; images?: number; pct?: number };

function LinuxBody({
  server,
  device,
  cves,
  onActed,
  autoAction,
  onAutoDone,
}: {
  server: OvServer;
  device?: Device;
  cves?: CvesResult | null;
  onActed: () => void;
  autoAction?: AutoAction | null;
  onAutoDone?: () => void;
}) {
  const jobs = useHostJobs(server.host_id).filter((j) => j.state === "running");
  const run = useRun(() => onActed());
  const [planMode, setPlanMode] = useState<"security" | "all" | "">("");
  const [plan, setPlan] = useState<DryrunPlan | null>(null);
  const [engineAck, setEngineAck] = useState(false);
  const [reason, setReason] = useState("");
  const [restartOpen, setRestartOpen] = useState(false);
  const [restartName, setRestartName] = useState("");
  const [restartAt, setRestartAt] = useState("");
  const [diskOpen, setDiskOpen] = useState(false);
  const [diskBusy, setDiskBusy] = useState(false);
  const [diskError, setDiskError] = useState("");
  const [disk, setDisk] = useState<DiskPreview | null>(null);

  const hostName = server.name;
  const hostId = server.host_id;
  const pkgs = server.packages;
  const sec = pkgs.filter((p) => p.security);
  const other = pkgs.filter((p) => !p.security);
  const due = server.due_stacks.filter((s) => s.updates === "auto" && s.newer);
  const pause = server.freeze;
  const asking = !!pause && !reason.trim();
  const override = pause ? reason : "";
  const wait = run.busy || asking || !!server.restart.restarting;
  const q = new URLSearchParams(useSearch());
  const manage = !!device && q.get("manage") === "1" && q.get("server") === device.id;
  const waitingParts: string[] = [];
  if (sec.length) waitingParts.push(`${sec.length} security ${sec.length === 1 ? "update" : "updates"}`);
  if (other.length) waitingParts.push(`${other.length} other ${other.length === 1 ? "update" : "updates"}`);
  if (due.length) waitingParts.push(`${due.length} container ${due.length === 1 ? "update" : "updates"}`);
  const statusText = server.restart.restarting
    ? `Restarting, sent ${ago(server.restart.restarting)}. This page shows when it is back.`
    : !server.checked
    ? "Updates not checked yet."
    : server.gone
      ? `${server.name} was deleted in Proxmox. ${server.gone}`
    : !server.ok
      ? `The last check failed: ${server.error || "reason unknown"}`
      : server.offline
        ? "Switched off. The last known state is shown."
        : server.restart.required
          ? `Restart needed: ${server.restart.reason || "updates waiting for a restart"}`
          : waitingParts.length
            ? `${waitingParts.join(" and ")} ${waitingParts.length === 1 ? "is" : "are"} waiting`
            : "Up to date. Nothing to install.";

  const preview = (mode: "security" | "all") =>
    run.run(
      async () => {
        const res = await read<{ plan: DryrunPlan }>("patching.dryrun", { host_id: hostId, mode });
        setEngineAck(false);
        setPlanMode(mode);
        setPlan(res.plan);
      },
      "",
      false,
    );
  const install = async (e: Event) => {
    e.preventDefault();
    if (!plan || !planMode) return;
    const r = await run.run(
      () =>
        op<{ changed: string[] }>("patching.run", {
          host_id: hostId,
          mode: planMode,
          digest: plan.digest || "",
          engine_ack: engineAck,
          override,
        }),
      (x) => `Installed. ${plural(x.changed.length, "package")} changed.`,
    );
    if (r) (setPlan(null), setPlanMode(""), setEngineAck(false));
  };
  const openDisk = () => {
    setDiskOpen(true);
    setDisk(null);
    setDiskError("");
    setDiskBusy(true);
    read<{ disk?: DiskPreview }>("healing.choices", { host_id: hostId })
      .then((r) => setDisk(r.disk || {}), (e) => setDiskError(errMessage(e)))
      .finally(() => setDiskBusy(false));
  };

  useEffect(() => {
    if (!autoAction) return;
    if (autoAction.kind === "retry") {
      const kind = server.unresolved_failure?.kind;
      if (kind === "stacks") {
        if (due.length > 0) {
          void run.run(
            () => op("patching.stacks_run", { host_id: hostId, targets: due.map((s) => s.path), override }),
            (r) => stackRunNote(r),
          );
        }
      } else if (kind === "reboot") {
        setRestartOpen(true);
      } else if (pkgs.length > 0) {
        void preview(sec.length > 0 ? "security" : "all");
      }
    } else if (autoAction.kind === "install") {
      if (pkgs.length > 0) void preview(sec.length > 0 ? "security" : "all");
    } else if (autoAction.kind === "restart") {
      if (server.restart.required) setRestartOpen(true);
    } else if (autoAction.kind === "disk") {
      openDisk();
    }
    onAutoDone?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoAction?.token]);

  return (
    <>
      {pause && (
        <label class="field">
          <span>Updates are paused{pause.reason ? ` (${pause.reason})` : ""}. Why update anyway?</span>
          <input id={`up-why-${hostId}`} required maxLength={200} value={reason} onInput={(e) => setReason(e.currentTarget.value)} />
        </label>
      )}
      <div class={`uo-status${server.ok && !server.restart.required && !waitingParts.length ? " is-ok" : ""}`}>
        <span class="uo-status-dot" aria-hidden="true" />
        <strong>{statusText}</strong>
        <div class="uo-status-actions">
          {!server.gone && server.restart.required && (
            <button type="button" class="bt go" disabled={wait} onClick={() => setRestartOpen(true)}>Restart</button>
          )}
          {!server.gone && sec.length > 0 && (
            <button type="button" class={server.restart.required ? "bt" : "bt go"} disabled={wait} onClick={() => void preview("security")}>Install security updates</button>
          )}
          {!server.gone && pkgs.length > 0 && (
            <button type="button" class={server.restart.required || sec.length ? "bt" : "bt go"} disabled={wait} onClick={() => void preview("all")}>Install all</button>
          )}
          {server.gone && device && (
            <button type="button" class="bt go" onClick={() => void removeMachine(device)}>Remove from OpsDesk…</button>
          )}
          {!server.restart.required && !pkgs.length && (
            <button type="button" class="bt" disabled={run.busy} onClick={() => void run.run(() => op("patching.refresh", { host_id: hostId }), "Checked again.")}>{server.ok ? "Check again" : "Try again"}</button>
          )}
          {device && <a class="up-more" href={`/app/devices/${encodeURIComponent(device.id)}`}>Open the device</a>}
        </div>
      </div>
      <PackageTable packages={pkgs} serverId={hostId} cves={cves} />
      <div class="uo-card-grid">
        <CveCard server={server} cves={cves} />
        <SystemCard server={server} />
        <AutoCard server={server} />
        <LastInstallsCard server={server} />
        <ContainersCard server={server} />
        <OldCode restart={server.restart} />
        <SafeCopyCard server={server} />
      </div>
      {(pkgs.length > 0 || due.length > 0) && (
        <Explain kind="update" subject={hostId} label="What could break?" area="updates" saved />
      )}
      {jobs.map((j) => (
        <p class="s" role="status" key={j.id}>{j.label}: {j.detail || "running"} · started {ago(j.started)}</p>
      ))}
      <div class="acts">
        {due.length > 0 && (
          <Confirm
            label={`Update ${plural(due.length, "container")}`}
            title={`Update ${plural(due.length, "container stack")} on ${hostName}?`}
            confirmLabel="Update containers"
            busy={wait}
            secondary
            onConfirm={async () => void (await run.run(() => op("patching.stacks_run", { host_id: hostId, targets: due.map((s) => s.path), override }), (r) => stackRunNote(r)))}
          >
            Pulls newer images and recreates the containers. A stack rolls back if its health check fails.
          </Confirm>
        )}
        {!server.is_windows && typeof server.space.root_free_mb === "number" && server.space.root_free_mb < 512 && (
          <button type="button" class="bt" disabled={run.busy} onClick={openDisk}>Free up space</button>
        )}
      </div>
      <Status error={run.error} note={run.note} />
      {device?.managed && <ServerChoices device={device} onActed={onActed} startOpen={manage} overrideReason={override} acting={run.busy} />}

      {plan && planMode && (
        <form class="confirm" onSubmit={(e) => void install(e)} aria-label="The plan">
          <strong>The plan for {hostName}: {planMode === "security" ? "security updates" : "all updates"}</strong>
          <p class="muted">
            {plural((plan.packages ?? []).length, "package")} to install
            {(plan.removals ?? []).length > 0 ? `, ${plural(plan.removals!.length, "removal")}: ${plan.removals!.map((r) => r.name).join(", ")}` : ""}.
          </p>
          {plan.restarts_opsdesk && <p class="warn-text">{RESTARTS_OPSDESK}</p>}
          {plan.snapshot && <p class="s">{plan.snapshot.text}</p>}
          {!!plan.predicted_reboot?.length && <p class="s">A restart will probably be needed afterwards: {plan.predicted_reboot.join(", ")}.</p>}
          {(plan.careful?.notes ?? []).length > 0 && <p class="s">Consequences: {plan.careful!.notes.join("; ")}</p>}
          {(plan.engine_packages ?? []).length > 0 && (
            <label class="check">
              <input type="checkbox" checked={engineAck} onChange={(e) => setEngineAck(e.currentTarget.checked)} required />
              Docker engine packages ({plan.engine_packages!.join(", ")}) will restart the containers on this server
            </label>
          )}
          <div class="acts">
            <button type="submit" class="bt go" disabled={wait || ((plan.engine_packages ?? []).length > 0 && !engineAck)}>
              {run.busy ? "Installing…" : `Install ${planMode} updates now`}
            </button>
            <button type="button" class="bt" disabled={run.busy} onClick={() => (setPlan(null), setPlanMode(""))}>Cancel</button>
          </div>
        </form>
      )}

      {restartOpen && (
        <div class="up-two">
          <form
            class="confirm"
            aria-label="Restart now"
            onSubmit={(e) => {
              e.preventDefault();
              void run
                .run(
                  () => op("patching.reboot_now", { host_id: hostId, confirm: restartName.trim(), override }),
                  `${hostName} is restarting. This page shows when it is back.`,
                )
                .then((ok) => ok && (setRestartOpen(false), setRestartName("")));
            }}
          >
            <strong>Restart {hostName} now?</strong>
            <p class="muted">
              Every service and container on it stops while it restarts.
              {server.is_local ? " OpsDesk runs on this server: OpsDesk and the VPN are away until it is up." : ""}
            </p>
            <label class="field">
              <span>Type <span class="mono">{hostName}</span> to confirm</span>
              <input value={restartName} autoComplete="off" placeholder={hostName} onInput={(e) => setRestartName(e.currentTarget.value)} required />
            </label>
            <div class="acts">
              <button type="submit" class="bt go" disabled={wait || restartName.trim() !== hostName}>
                {run.busy ? "Restarting…" : "Restart now"}
              </button>
              <button type="button" class="bt" disabled={run.busy} onClick={() => (setRestartOpen(false), setRestartName(""))}>Cancel</button>
            </div>
          </form>
          <form
            class="flow"
            aria-label="Schedule a restart"
            onSubmit={(e) => {
              e.preventDefault();
              void run.run(() => op("patching.reboot_schedule", { host_id: hostId, at_raw: restartAt, override }), "Restart scheduled.");
            }}
          >
            <label class="field">
              <span>Or restart at</span>
              <input type="datetime-local" value={restartAt} onInput={(e) => setRestartAt(e.currentTarget.value)} required />
            </label>
            <div><button type="submit" class="bt" disabled={wait}>Schedule the restart</button></div>
          </form>
        </div>
      )}
      {diskOpen && (
        <form
          class="confirm"
          aria-label="Free up space"
          onSubmit={(e) => {
            e.preventDefault();
            void run
              .run(() => op("patching.disk_clean", { host_id: hostId }), "Old Docker images cleared.")
              .then((ok) => ok && setDiskOpen(false));
          }}
        >
          <strong>Free up space on {hostName}?</strong>
          {diskBusy && <p class="s">Checking old Docker images…</p>}
          {diskError && <p class="error" role="alert">{diskError}</p>}
          {disk && !diskBusy && (
            <p class="muted">
              {disk.bytes ? `${bytes(Number(disk.bytes))} could be cleared` : "There is nothing to clear right now"}
              {typeof disk.images === "number" && disk.images > 0 ? ` (${plural(disk.images, "old image")})` : ""}
              {typeof disk.pct === "number" ? `. The disk is ${disk.pct}% full.` : "."}
            </p>
          )}
          <div class="acts">
            <button type="submit" class="bt go" disabled={run.busy || diskBusy}>
              {run.busy ? "Clearing…" : "Clear old images"}
            </button>
            <button type="button" class="bt" disabled={run.busy} onClick={() => setDiskOpen(false)}>Cancel</button>
          </div>
        </form>
      )}
    </>
  );
}

export function ServerBody({
  server,
  device,
  cves,
  onActed,
  autoAction,
  onAutoDone,
}: {
  server: OvServer;
  device?: Device;
  cves?: CvesResult | null;
  onActed: () => void;
  autoAction?: AutoAction | null;
  onAutoDone?: () => void;
}) {
  if (server.is_windows)
    return <WindowsBody server={server} device={device} cves={cves} onActed={onActed} autoAction={autoAction} onAutoDone={onAutoDone} />;
  return (
    <LinuxBody
      server={server}
      device={device}
      cves={cves}
      onActed={onActed}
      autoAction={autoAction}
      onAutoDone={onAutoDone}
    />
  );
}
