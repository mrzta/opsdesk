// The chosen machine: its state and the buttons that fix it, what waits (security first), containers and facts.
import { useState } from "preact/hooks";
import { useHostJobs } from "../../../src/device-store";
import { ago, bytes, dur } from "../../../src/format";
import type { Device } from "../../../src/types";
import { clock, type PolicyRow } from "../../../src/views/updates/common";
import type { CvesItem, CvesResult } from "../../../src/views/updates/cves";
import { kindWord, waitSince, type OvServer } from "../../../src/views/updates/overview-types";
import { goMachine, openPage } from "../../nav";
import { removeMachine } from "../../../src/remove-machine";
import { cancelRestart, checkAgain, freeSpace, installLinux, installWindows, restartAt, restartNow, updateStacks } from "./actions";
import { Choices } from "./choices";
import { Explain } from "./explain";
import { Menu, useRead, type Item, type MenuAt } from "./ui";
import { ACTIVE_INSTALL, count, safeLink, stateOf } from "./util";

function installText(s: OvServer): string {
  const i = s.install;
  if (!i) return "";
  const of = `${Math.max(1, i.done)} of ${Math.max(1, i.total)} Windows updates…`;
  if (i.state === "searching") return "Searching Windows Update…";
  if (i.state === "downloading") return `Downloading ${of}`;
  if (i.state === "installing") return `Installing ${of}`;
  if (i.state === "done") return `Installed ${count(i.total || i.done || 0, "Windows update")}${i.reboot ? ". Restart to finish" : ""}. ${i.warning ?? ""}`;
  if (i.state === "failed") return /^\d+ of \d+ installed;/.test(i.error) ? i.error : `Windows update failed: ${i.error || "Windows reported a failure."}`;
  return "";
}

function Buttons({ s, device }: { s: OvServer; device?: Device }) {
  const [menu, setMenu] = useState<MenuAt | null>(null);
  const policies = useRead<{ hosts: PolicyRow[] }>("patching.policies_fleet"); // read again after every action
  const real = s.updates.filter((u) => !u.app_update);
  const dueStacks = s.due_stacks.filter((st) => st.updates === "auto" && st.newer);
  const sec = s.is_windows ? real.filter((u) => u.kind === "security").length : s.packages.filter((p) => p.security).length;
  const all = s.is_windows ? real.filter((u) => u.kind !== "driver" && u.kind !== "feature").length : s.packages.length;
  const can = !s.is_windows || (s.can_install !== false && !!s.windows_sent);
  const busy = !!s.restart.restarting || (!!s.install && ACTIVE_INSTALL.includes(s.install.state));
  const restart = s.restart.required;
  const full = !s.is_windows && typeof s.space.root_free_mb === "number" && s.space.root_free_mb < 512;
  const install = (mode: "security" | "all") => (s.is_windows ? installWindows(s, mode) : installLinux(s, mode));
  const more: Item[] = [];
  if (can && s.is_windows && real.length) more.push({ label: "Choose updates…", run: () => installWindows(s, "chosen"), off: busy });
  if (!restart) more.push({ label: "Restart…", run: () => restartNow(s), off: busy || (s.is_windows && !s.windows_sent) });
  if (restart && s.is_windows) more.push({ label: "Restart tonight…", run: () => restartNow(s, true), off: busy });
  if (!s.is_windows) more.push({ label: "Restart at a time…", run: () => restartAt(s), off: busy });
  // A Windows PC keeps its own plan; for the others OpsDesk says whether one exists (unknown: keep the way to cancel).
  const planned = !!policies.error || !!policies.data?.hosts.find((h) => h.host_id === s.host_id)?.reboot_at;
  if (s.is_windows ? restart : planned) more.push({ label: "Cancel a planned restart", run: () => cancelRestart(s), off: busy });
  more.push({ label: "Past updates and logs", run: () => openPage(`/activity?cat=updates&device=${encodeURIComponent(device?.id ?? `host-${s.host_id}`)}`) });
  if (device) more.push({ label: "Open the machine", run: () => goMachine(device.id) });
  // Nothing can be installed or restarted on a machine that is gone: only removing it is left.
  if (s.gone && device) {
    return (
      <div class="up-acts">
        <button type="button" class="dk-btn primary" onClick={() => void removeMachine(device).then((done) => done && openPage("/updates"))}>
          Remove from OpsDesk…
        </button>
        <button type="button" class="dk-btn" disabled={busy} onClick={() => checkAgain(s)}>
          Check again
        </button>
      </div>
    );
  }
  return (
    <div class="up-acts">
      {restart && (
        <button type="button" class="dk-btn primary" disabled={busy} onClick={() => restartNow(s)}>
          Restart…
        </button>
      )}
      {can && sec > 0 && (
        <button type="button" class={`dk-btn${restart ? "" : " primary"}`} disabled={busy} onClick={() => install("security")}>
          Install security ({sec})…
        </button>
      )}
      {can && all > sec && (
        <button type="button" class={`dk-btn${restart || sec ? "" : " primary"}`} disabled={busy} onClick={() => install("all")}>
          Install all ({all})…
        </button>
      )}
      {dueStacks.length > 0 && (
        <button type="button" class="dk-btn" onClick={() => updateStacks(s)}>
          Update {count(dueStacks.length, "container")}…
        </button>
      )}
      {full && (
        <button type="button" class="dk-btn" onClick={() => void freeSpace(s)}>
          Free up space…
        </button>
      )}
      <button type="button" class="dk-btn" disabled={busy} onClick={() => checkAgain(s)}>
        Check again
      </button>
      <button
        type="button"
        class="dk-btn"
        aria-haspopup="menu"
        onClick={(e) => {
          const box = e.currentTarget.getBoundingClientRect();
          setMenu({ x: box.left, y: box.bottom + 6, items: more });
        }}
      >
        More
      </button>
      {menu && <Menu at={menu} close={() => setMenu(null)} />}
    </div>
  );
}

function statusText(s: OvServer): string {
  if (s.is_windows && !s.windows_sent) return "Update the OpsDesk app on this PC to see its Windows updates.";
  if (s.restart.restarting) return `Restarting, sent ${ago(s.restart.restarting)}. This page shows when it is back.`;
  if (!s.checked) return "Updates not checked yet.";
  if (s.gone) return `${s.name} was deleted in Proxmox. ${s.gone}`;
  if (!s.ok) return `The last check failed: ${s.error || "reason unknown"}`;
  if (s.offline) return "Switched off. The last known state is shown.";
  if (s.restart.required) {
    if (s.is_windows) return `Restart to finish${s.restart.since ? `, waiting ${waitSince(s.restart.since)}` : ""}`;
    return `Restart needed: ${s.restart.reason || "updates waiting for a restart"}`;
  }
  if (s.pending.total) return "Updates are waiting.";
  return "Up to date. Nothing to install.";
}

function CveLinks({ rows }: { rows: CvesItem[] }) {
  return (
    <>
      {rows.slice(0, 6).map((r) => (
        <a
          key={r.cve}
          class={`up-gap${r.attacked ? " bad" : ""}`}
          href={safeLink(r.link, r.cve)}
          target="_blank"
          rel="noopener noreferrer"
          title={[r.cve, r.summary, r.state_label, r.attacked ? "attacked in the wild" : ""].filter(Boolean).join(": ")}
        >
          {r.cve}
        </a>
      ))}
    </>
  );
}

function WindowsWaiting({ s, mine }: { s: OvServer; mine: CvesItem[] }) {
  const updates = s.updates.filter((u) => !u.app_update).sort((a, b) => Number(b.kind === "security") - Number(a.kind === "security"));
  return (
    <>
      {s.updates
        .filter((u) => u.app_update)
        .map((u) => (
          <p class="dk-muted" key={u.id}>
            {u.title}: update the OpsDesk app from its own menu on this PC.
          </p>
        ))}
      {!updates.length ? (
        <p class="dk-muted">No Windows updates waiting.</p>
      ) : (
        <div class="up-tablebox">
          <table class="up-table up-t-win">
            <thead>
              <tr>
                <th>Update</th>
                <th>Kind</th>
                <th>Size</th>
                <th>Restart</th>
                <th>Waiting</th>
              </tr>
            </thead>
            <tbody>
              {updates.map((u) => (
                <tr key={u.id || u.title}>
                  <td title={[u.title, u.kb, u.downloaded ? "downloaded" : "not downloaded"].join(" · ")}>
                    {u.title || u.kb || "Unknown update"}{" "}
                    <small>
                      {u.kb}
                      {u.downloaded ? " · downloaded" : ""}
                    </small>{" "}
                    <CveLinks rows={mine.filter((r) => (u.kb ? r.fixed.includes(u.kb) : r.package === "Windows"))} />
                  </td>
                  <td data-label="Kind" class={u.kind === "security" ? "bad" : ""}>{kindWord(u.kind)}</td>
                  <td data-label="Size">{u.size ? bytes(u.size) : "unknown"}</td>
                  <td data-label="Restart">{u.restart ? "Yes" : "No"}</td>
                  <td data-label="Waiting">{u.since ? waitSince(u.since) : "unknown"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

function Waiting({ s, cves }: { s: OvServer; cves: CvesResult | null }) {
  const mine = (cves?.items ?? []).filter((r) => r.server_id === s.host_id && r.state === "waiting");
  if (s.is_windows) return <WindowsWaiting s={s} mine={mine} />;
  const packages = [...s.packages].sort((a, b) => Number(b.security) - Number(a.security));
  if (!packages.length) return <p class="dk-muted">{s.checked && s.ok ? "No packages waiting." : "What waits is unknown."}</p>;
  return (
    <div class="up-tablebox">
      <table class="up-table up-t-pkg">
        <thead>
          <tr>
            <th>Package</th>
            <th>Installed and new</th>
            <th>Kind</th>
            <th>Fixes</th>
            <th>Waiting</th>
          </tr>
        </thead>
        <tbody>
          {packages.map((p) => {
            const src = p.source || p.name;
            const kernel = /^linux-(image|headers|meta|generic|modules|signed|virtual|raspi)/.test(p.name) || /^linux/.test(src);
            return (
              <tr key={p.name}>
                <td title={[p.name, p.touches].filter(Boolean).join(" · ")}>
                  {p.changelog ? (
                    <a href={p.changelog} target="_blank" rel="noreferrer">
                      {p.name}
                    </a>
                  ) : (
                    p.name
                  )}
                </td>
                <td data-label="Installed and new" title={`${p.current} → ${p.new}`}>
                  {p.current || "unknown"} → {p.new || "unknown"}
                </td>
                <td data-label="Kind" class={p.security ? "bad" : ""}>{p.security ? "Security" : "Other"}</td>
                <td data-label="Fixes">
                  <CveLinks rows={mine.filter((r) => r.package === src || r.package === p.name || (kernel && r.package === "linux"))} />
                </td>
                <td data-label="Waiting">{p.waiting_since ? waitSince(p.waiting_since) : "unknown"}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function factsOf(s: OvServer): [string, string][] {
  const auto = s.auto;
  const r = s.restart;
  const installed = r.kernel_installed && r.kernel_installed !== r.kernel_running ? `, newest installed ${r.kernel_installed}` : "";
  const restart = auto.restart && auto.restart !== "never" ? `restart: ${auto.restart.replace(/^weekday:/, "weekday ")}` : "no automatic restart";
  const automatic = s.is_windows
    ? s.can_install === false
      ? "Updates are installed in Windows' own settings."
      : "Updates never install by themselves."
    : [s.next_auto ? `Next ${clock(s.next_auto)}` : s.next_note, auto.what, auto.rule, auto.start && auto.end ? `${auto.start} to ${auto.end}` : "", restart].filter(Boolean).join(" · ");
  const copy = s.safe_copy.possible
    ? `Snapshot on ${s.safe_copy.pve_host_name || "Proxmox"} before installing${s.safe_copy.soak_days ? `, kept ${s.safe_copy.soak_days} days` : ""}`
    : s.is_windows
      ? ""
      : "No";
  return (
    [
      ["System", s.system || "unknown"],
      ["Checked", s.checked ? ago(s.checked) : "never"],
      ["Kernel", r.kernel_running ? `${r.kernel_running}${installed}` : ""],
      ["Up since", s.booted_at ? ago(s.booted_at) : ""],
      ["Support", !s.supported ? s.unsupported_reason || (s.support.ends ? `Ended ${s.support.ends}` : "None") : s.support.known && s.support.ends ? `Until ${s.support.ends}` : ""],
      ["Free on /", typeof s.space.root_free_mb === "number" ? bytes(s.space.root_free_mb * 1024 * 1024) : ""],
      ["Active hours", s.active_hours ? `${s.active_hours[0]}:00 to ${s.active_hours[1]}:00` : ""],
      ["Automatic", automatic],
      ["Paused", s.freeze ? `Until ${s.freeze.end || "the pause ends"}${s.freeze.reason ? `: ${s.freeze.reason}` : ""}` : ""],
      ["Safe copy", copy],
      ["Still running old code", [...(r.services ?? []), ...(r.containers ?? []).map((c) => `${c.name} (container)`)].join(", ")],
      ["Restart because of", r.packages.join(", ")],
    ] as [string, string][]
  ).filter(([, v]) => v);
}

export function MachineUpdates({ s, device, cves, manage, onCves }: { s: OvServer; device?: Device; cves: CvesResult | null; manage: boolean; onCves: (host: string) => void }) {
  const jobs = useHostJobs(s.host_id).filter((j) => j.state === "running");
  const state = stateOf(s);
  const rows = (cves?.items ?? []).filter((r) => r.server_id === s.host_id);
  const cveCount = (keep: (r: CvesItem) => boolean) => new Set(rows.filter(keep).map((r) => r.cve)).size;
  const progress = s.is_windows ? installText(s) : "";
  return (
    <>
      <div class="up-head">
        <h2 class="ph-section" title={s.name}>{s.name}</h2>
        <span class={`up-state ${state.tone}`}>{state.text}</span>
      </div>
      <p class={s.checked && !s.ok ? "dk-err" : "dk-muted"}>{statusText(s)}</p>
      {s.unresolved_failure && (
        <p class="dk-err">
          {s.unresolved_failure.summary || "The last run failed."} ({ago(s.unresolved_failure.at)})
        </p>
      )}
      <Buttons s={s} device={device} />
      {!s.supported && s.is_local && (
        <div>
          <button type="button" class="dk-link" onClick={() => openPage("/add?self")}>
            Add this computer as a server
          </button>
        </div>
      )}
      {progress && (
        <p class={s.install?.state === "failed" ? "dk-err" : "dk-muted"} role="status">
          {progress}
        </p>
      )}
      {jobs.map((j) => (
        <p class="dk-muted" role="status" key={j.id}>
          {j.label}: {j.detail || "running"} · started {ago(j.started)}
        </p>
      ))}

      {(!s.is_windows || s.windows_sent) && (
        <section class="up-box">
          <h2 class="ph-section">Waiting updates</h2>
          <Waiting s={s} cves={cves} />
          {!s.is_windows && (s.packages.length > 0 || s.due_stacks.length > 0) && <Explain kind="update" subject={s.host_id} label="What could break?" area="updates" />}

          {rows.length > 0 && (
            <p>
              CVEs: {cveCount((r) => r.state === "waiting" || r.state === "restart")} you can fix, {cveCount((r) => r.state === "no_fix")} without a fix, {cveCount((r) => r.attacked)} attacked.{" "}
              <button type="button" class="dk-link" onClick={() => onCves(s.host_id)}>
                Show them
              </button>
            </p>
          )}
        </section>
      )}

      {s.containers.length > 0 && (
        <section class="up-box">
          <h2 class="ph-section">Containers</h2>
          {s.containers.map((c) => (
            <div class="up-line" key={`${c.path}-${c.image}`}>
              <span class="up-cut" title={`${c.image} · ${c.path}`}>
                {c.image || c.stack || "Container"}
              </span>
              <span class={c.newer ? "warn" : "dk-muted"}>{c.newer ? "Newer image" : "Current"}</span>
              <span class="dk-muted">{c.updates_by === "off" ? "by hand" : `updates by ${c.updates_by}`}</span>
            </div>
          ))}
        </section>
      )}

      <section class="up-box">
        <h2 class="ph-section">About</h2>
        <dl class="up-dl">
          {factsOf(s).map(([k, v]) => (
            <div key={k}>
              <dt>{k}</dt>
              <dd>{v}</dd>
            </div>
          ))}
        </dl>
      </section>

      {!!s.last_runs?.length && (
        <section class="up-box">
          <h2 class="ph-section">Last installs</h2>
          {(s.last_runs ?? []).slice(0, 3).map((r, i) => (
            <div class="up-line" key={i}>
              <span class="up-when">{r.at ? clock(r.at) : "Time unknown"}</span>
              <span class="up-cut" title={r.packages.join(", ")}>
                {r.count === null ? "Count unknown" : count(r.count, "package")}
                {r.packages.length ? `: ${r.packages.join(", ")}` : ""}
              </span>
              <span class="dk-muted">{[r.duration_secs ? dur(r.duration_secs) : "", r.result === "ok" ? "installed" : r.result].filter(Boolean).join(" · ")}</span>
            </div>
          ))}
        </section>
      )}

      {!s.is_windows && device?.managed && <Choices key={s.host_id} device={device} server={s} open={manage} />}
    </>
  );
}
