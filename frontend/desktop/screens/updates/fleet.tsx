// Nothing chosen: the fleet in one line, "Update all" with its progress, what needs attention, and across all machines.
import { useState } from "preact/hooks";
import { call } from "../../../src/api";
import { confirmed } from "../../../src/confirm-you";
import { ago } from "../../../src/format";
import { ask } from "../../../src/modal";
import type { Device } from "../../../src/types";
import type { CvesResult } from "../../../src/views/updates/cves";
import { ACTIVE_JOB, type Rollout } from "../../../src/views/updates/common";
import { dayLabel, deviceForHost, timeLabel, waitSince, type OvAttention, type OvData, type OvServer } from "../../../src/views/updates/overview-types";
import { openPage } from "../../nav";
import { checkAgain, freeSpace, installLinux, installWindows, restartNow, updateStacks } from "./actions";
import { problem, question, quietly, say, useRead, Wait } from "./ui";
import { count, refreshStores, serverPath, show } from "./util";

function PlanWindow({ close }: { close: () => void }) {
  const [mode, setMode] = useState("all");
  const [reboot, setReboot] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const { data: d, error: readError, reload } = useRead<Rollout>("patching.rollout", { mode, reboot });
  const waves = d?.plan.waves ?? [];
  const ready = !busy && waves.length > 0 && (!d?.active_freeze || !!reason.trim());
  async function start(e: Event) {
    e.preventDefault();
    if (!ready) return;
    setBusy(true);
    setError("");
    try {
      await confirmed(() => call("patching.update_all", { mode, reboot, override: reason }));
      say("Started. One server at a time.");
      await refreshStores();
      close();
    } catch (err) {
      setError(problem(err));
      setBusy(false);
    }
  }
  return (
    <form class="dk-form up-dlg" onSubmit={(e) => void start(e)}>
      <label class="dk-field">
        <span>Which updates</span>
        <select value={mode} onChange={(e) => setMode(e.currentTarget.value)}>
          <option value="all">All updates</option>
          <option value="security">Security updates</option>
        </select>
      </label>
      <label class="up-check"><input type="checkbox" checked={reboot} onChange={(e) => setReboot(e.currentTarget.checked)} /> Restart servers that need it</label>
      {!d && <Wait what="The plan" error={readError} retry={reload} />}
      {d?.plan.error && <p class="dk-err" role="alert">{d.plan.error}</p>}
      {d && !d.plan.error && !waves.length && <p>Nothing to update{reboot ? " or restart" : ""}.</p>}
      <div class="up-choose">
        {waves.map((w) => (
          <div key={w.name}>
            <b>{w.name === "canary" ? "First" : waves.length > 1 ? `Then, after ${d!.plan.soak_hours} hours, each in its update window` : "In this order"}</b>
            {w.hosts.map((h) => (
              <p key={h.name}>
                <strong>{h.name}</strong>: {[h.update && "update", h.reboot && "restart"].filter(Boolean).join(" and ")}
                {!!h.why?.length && <small>{h.why.join("; ")}</small>}
                {h.reboot && !!h.loses_mounts?.length && <small>Its restart interrupts shares on {h.loses_mounts.join(", ")}; they are remounted when it is back.</small>}
                {h.reboot && !!h.stops_guests?.length && <small>Its restart stops {h.stops_guests.join(", ")}.</small>}
              </p>
            ))}
          </div>
        ))}
      </div>
      {d?.active_freeze && waves.length > 0 && (
        <label class="dk-field">
          <span>Updates are paused until {d.active_freeze.end} ({d.active_freeze.reason}). Why update anyway?</span>
          <input value={reason} maxLength={200} onInput={(e) => setReason(e.currentTarget.value)} />
        </label>
      )}
      {waves.length > 0 && <p>One server at a time.{waves.length > 1 ? " If one of the first fails, the rest are not started and you get an alert." : ""}</p>}
      {error && <p class="dk-err" role="alert">{error}</p>}
      <div class="dk-actions">
        <button type="submit" class="dk-btn primary" disabled={!ready}>{busy ? "Starting…" : "Start"}</button>
        <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function updateAll() {
  void ask<void>("Update all servers", (close) => <PlanWindow close={() => close()} />);
}

const JOB_TITLE: Record<string, string> = {
  running: "Updating servers",
  soaking: "First servers updated; watching them before the rest",
  waiting: "The rest are waiting for their update window",
  interrupted: "Stopped when OpsDesk restarted",
};

function Job({ job }: { job: NonNullable<Rollout["job"]> }) {
  const active = ACTIVE_JOB.includes(job.status);
  const now = () =>
    question({
      title: "Skip the wait and update the rest now?",
      lead: "This also ignores their update windows and any pause on updates.",
      button: "Update now",
      run: async () => {
        await call("patching.update_all_main_now", {});
        await refreshStores();
        return "Started.";
      },
    });
  return (
    <section class="up-box" aria-label="Update all progress" aria-live="polite">
      <div class="up-head">
        <h2 class="ph-section">{JOB_TITLE[job.status] ?? "Update all stopped"}</h2>
        <span class="dk-muted">{job.mode === "security" ? "Security updates" : "All updates"}{job.reboot ? ", then restarts" : ""} · started {ago(job.started)}</span>
        {active && job.status !== "running" && <button type="button" class="dk-btn up-sm" onClick={now}>Update the rest now…</button>}
        {active && (
          <button type="button" class="dk-btn up-sm" onClick={() => void quietly(() => call("patching.update_all_cancel", {}), "Stopping after the current server.", refreshStores)}>Stop</button>
        )}
      </div>
      {job.soak_until ? <p class="dk-muted">The rest start {new Date(job.soak_until * 1000).toLocaleString()} if these stay healthy.</p> : null}
      {job.error && <p class="dk-err" role="alert">{job.error}</p>}
      {[...(job.hosts ?? []), ...(job.reboots ?? []).map((r) => ({ ...r, step: `restart ${r.step}` }))].map((h, i) => (
        <div class="up-line" key={i} title={h.detail}>
          <span class="up-when">{h.name}</span>
          <span class="up-cut dk-muted">{h.detail}</span>
          <span>{h.wave === "canary" ? "first · " : ""}{h.step}</span>
        </div>
      ))}
    </section>
  );
}

function act(a: OvAttention, s: OvServer | undefined, path: string) {
  show(path);
  if (!s) return;
  const security = (s.pending.security ?? 0) > 0;
  const kind = a.action.kind;
  if (kind === "check") checkAgain(s);
  else if (kind === "retry") {
    const failed = s.unresolved_failure?.kind;
    if (failed === "stacks") updateStacks(s);
    else if (failed === "reboot") restartNow(s);
    else if (s.is_windows) installWindows(s, security ? "security" : "all");
    else if (s.packages.length) installLinux(s, security ? "security" : "all");
  } else if (kind === "install") {
    if (s.is_windows) installWindows(s, security ? "security" : "all");
    else if (s.packages.length) installLinux(s, security ? "security" : "all");
  } else if (kind === "restart" && s.restart.required) restartNow(s);
  else if (kind === "disk") void freeSpace(s);
}

type FleetProps = { data: OvData; devices: Device[]; rollout: Rollout | null; cves: CvesResult | null; onCves: () => void };

export function Fleet({ data, devices, rollout, cves, onCves }: FleetProps) {
  const distinct = (states: string[]) => new Set((cves?.items ?? []).filter((r) => states.includes(r.state)).map((r) => r.cve)).size;
  const canFix = cves ? distinct(["waiting", "restart"]) : data.facts.cves?.fixable ?? 0;
  const noFix = cves ? distinct(["no_fix"]) : data.facts.cves?.no_fix ?? 0;
  const [filter, setFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [newer, setNewer] = useState(true);
  const path = (host: string) => serverPath(deviceForHost(devices, host)?.id ?? host);
  const f = data.facts;
  const q = query.trim().toLowerCase();
  const packages = data.packages.filter(
    (p) =>
      (filter !== "security" || p.security) &&
      (filter !== "restart" || p.restart) &&
      (!q || [p.name, p.title, p.kb, p.new, p.touches, ...p.servers.map((s) => s.name)].join(" ").toLowerCase().includes(q)),
  );
  const containers = data.containers.filter((c) => !newer || c.newer);
  return (
    <>
      <p class="up-box up-facts">
        <span class={f.security.count ? "bad" : ""}>{f.security.count ? `${count(f.security.count, "security update", "security updates")} waiting, the oldest for ${waitSince(f.security.oldest)}` : "No security updates waiting"}</span>
        <span><b>{f.other.count}</b> other</span>
        <span><b>{f.containers.count}</b> newer images</span>
        <span class={f.restarts.count ? "warn" : ""}><b>{f.restarts.count}</b> restarts needed{f.restarts.count ? `, longest ${waitSince(f.restarts.longest)}` : ""}</span>
        <button type="button" class="dk-link" onClick={onCves}>{canFix} CVEs you can fix, {noFix} without a fix</button>
        {f.last_failure && (
          <button type="button" class="dk-link" onClick={() => show("/updates/history?failed=1")}>Last failure: {f.last_failure.host_name}, {ago(f.last_failure.at)}</button>
        )}
        <span>{f.next_install ? `Next automatic install: ${f.next_install.host_name}, ${dayLabel(f.next_install.at)} ${timeLabel(f.next_install.at)}` : "No automatic install planned"}</span>
      </p>
      {rollout?.job && <Job job={rollout.job} />}
      <section class="up-box">
      <h2 class="ph-section">{data.attention.length ? `${count(data.attention.length, "thing needs", "things need")} attention` : "Nothing needs attention"}</h2>
      {data.attention.map((a) => (
        <div class="up-line" key={a.id}>
          <span class={`up-dot ${a.tone === "bad" ? "bad" : "warn"}`} aria-hidden="true" />
          <span class="up-cut" title={a.text}><button type="button" class="up-plain" onClick={() => show(path(a.host_id))}>{a.text}</button></span>
          <button type="button" class="dk-btn up-sm" onClick={() => act(a, data.servers.find((s) => s.host_id === a.host_id), path(a.host_id))}>{a.action.label}</button>
        </div>
      ))}
      </section>

      <section class="up-box">
      <div class="up-head">
        <h2 class="ph-section">Waiting across machines ({packages.length})</h2>
        <select aria-label="Which packages" value={filter} onChange={(e) => setFilter(e.currentTarget.value)}>
          <option value="all">All</option>
          <option value="security">Security</option>
          <option value="restart">Needs a restart</option>
        </select>
        <input type="search" aria-label="Search packages" placeholder="Search packages" value={query} onInput={(e) => setQuery(e.currentTarget.value)} />
      </div>
      {!packages.length ? (
        <p class="dk-muted">{data.packages.length ? "No packages match." : "No packages are waiting on any server."}</p>
      ) : (
        <div class="up-tablebox">
          <table class="up-table up-t-fleetpkg">
            <thead><tr><th>Package</th><th>New version</th><th>Kind</th><th>On</th><th>Waiting</th></tr></thead>
            <tbody>
              {packages.map((p) => (
                <tr key={p.key}>
                  <td title={[p.title || p.name, p.kb, p.touches].filter(Boolean).join(" · ")}>
                    {p.changelog ? <a href={p.changelog} target="_blank" rel="noreferrer">{p.name}</a> : p.name}
                    {p.kind !== "linux" && <small> {p.kb || (p.kind === "app" ? "OpsDesk app" : "Windows update")}</small>}
                  </td>
                  <td data-label="New version" title={p.new}>{p.new}</td>
                  <td data-label="Kind" class={p.security ? "bad" : ""}>{p.security ? "Security" : p.kind === "linux" ? "Other" : p.touches}{p.restart ? ", restart" : ""}</td>
                  <td data-label="On" title={p.servers.map((s) => s.name).join(", ")}>
                    {p.servers.map((s) => <button type="button" class="dk-link up-gap" key={s.host_id} onClick={() => show(path(s.host_id))}>{s.name}</button>)}
                  </td>
                  <td data-label="Waiting">{p.waiting_since ? waitSince(p.waiting_since) : ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      </section>

      <section class="up-box">
      <div class="up-head">
        <h2 class="ph-section">Containers</h2>
        <label class="up-check"><input type="checkbox" checked={newer} onChange={(e) => setNewer(e.currentTarget.checked)} /> Newer images only</label>
      </div>
      {!containers.length ? (
        <p class="dk-muted">{data.containers.length ? "No newer images." : "No container stacks found on any server."}</p>
      ) : (
        <div class="up-tablebox">
          <table class="up-table up-t-fleetc">
            <thead><tr><th>Image</th><th>Running and available</th><th>Server</th><th>Updates by itself</th><th>Last updated</th></tr></thead>
            <tbody>
              {containers.map((c) => (
                <tr key={`${c.host_id}-${c.path}-${c.image}`}>
                  <td title={`${c.image} · ${c.stack}`}>{c.image || "unknown image"}</td>
                  <td data-label="Running and available" title={`${c.running} ${c.newer ? c.available : ""}`}>{c.running || "unknown"}{c.newer ? ` → ${c.available || "unknown"}` : ""}</td>
                  <td data-label="Server"><button type="button" class="dk-link" onClick={() => show(path(c.host_id))}>{c.host_name}</button></td>
                  <td data-label="Updates by itself">{c.updates_by === "auto" ? "Yes, automatically" : c.updates_by === "self" ? "Yes, itself" : c.locked ? `No: ${c.locked}` : "No, by hand"}</td>
                  <td data-label="Last updated">{c.last_updated ? ago(c.last_updated) : "unknown"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      </section>

      <section class="up-box">
      <h2 class="ph-section">Coming up in the next 7 days</h2>
      {!data.coming_up.length && <p class="dk-muted">Nothing automatic is planned.</p>}
      {data.coming_up.map((e) => (
        <div class="up-line" key={`${e.ts}-${e.kind}-${e.what}`}>
          <span class="up-when">{e.days || dayLabel(e.ts)} {e.time || timeLabel(e.ts)}</span>
          <span class="up-cut" title={e.what}>{e.paused ? "Paused: " : ""}{e.what}</span>
          <span class="dk-muted">{e.server || "All servers"}</span>
        </div>
      ))}
      </section>
      {!data.servers.length && <div><button type="button" class="dk-btn primary" onClick={() => openPage("/add")}>Add a server</button></div>}
    </>
  );
}
