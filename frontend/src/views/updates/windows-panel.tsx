// Windows PC updates: reading, confirming and installing updates, progress and restart actions.
// Shared by the Updates overview's opened PC row and the PC's own page.
import { usePoll } from "../../poll";
import { useEffect, useState } from "preact/hooks";
import { ago, bytes } from "../../format";
import { ask } from "../../modal";
import type { Device } from "../../types";
import { errMessage, op } from "../network/common";
import type { CvesItem, CvesResult } from "./cves";
import type { AutoAction } from "./overview";
import { kindWord, type OvServer, type OvUpdate, serverWindow, waitSince } from "./overview-types";

const AGREED = new Set(["driver", "feature"]);

function progressText(server: OvServer): string {
  const inst = server.install;
  if (!inst) return "";
  switch (inst.state) {
    case "searching":
      return "Searching Windows Update…";
    case "downloading":
      return `Downloading ${Math.max(1, inst.done)} of ${Math.max(1, inst.total)} Windows updates…`;
    case "installing":
      return `Installing ${Math.max(1, inst.done)} of ${Math.max(1, inst.total)} Windows updates…`;
    case "done": {
      const done = `Installed ${inst.total || inst.done || 0} Windows update${(inst.total || inst.done || 0) === 1 ? "" : "s"}${inst.reboot ? " — Restart to finish" : ""}.`;
      return inst.warning ? `${done} ${inst.warning}` : done;
    }
    case "failed": {
      const err = inst.error || "Windows reported a failure.";
      return /^\d+ of \d+ installed;/.test(err) ? err : `Windows update failed: ${err}`;
    }
  }
  return "";
}

function tonightDelay(): number {
  const at = new Date();
  at.setHours(2, 0, 0, 0);
  if (at.getTime() <= Date.now() + 120000) at.setDate(at.getDate() + 1);
  return Math.min(86400, Math.max(30, Math.round((at.getTime() - Date.now()) / 1000)));
}

function InstallConfirm({
  server,
  mode,
  close,
  done,
}: {
  server: OvServer;
  mode: "security" | "all" | "chosen";
  close: () => void;
  done: () => void;
}) {
  const choices = server.updates.filter((u) => !u.app_update);
  const initial = () => {
    if (mode === "security") return new Set(choices.filter((u) => u.kind === "security").map((u) => u.id));
    if (mode === "all") return new Set(choices.filter((u) => !AGREED.has(u.kind)).map((u) => u.id));
    return new Set<string>();
  };
  const [picked, setPicked] = useState<Set<string>>(initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const chosen = choices.filter((u) => picked.has(u.id));
  const toggle = (id: string) =>
    setPicked((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  async function submit(e: Event) {
    e.preventDefault();
    if (!chosen.length) return;
    setBusy(true);
    setError("");
    try {
      await op("agent.updates_install", { host_id: server.host_id, mode, ids: chosen.map((u) => u.id) });
      done();
      close();
    } catch (err) {
      setError(errMessage(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form class="flow uo-win-confirm" onSubmit={(e) => void submit(e)}>
      {!choices.length && <p class="muted">No Windows updates are waiting on {server.name}.</p>}
      <p class="muted">
        Tick exactly what Windows should install. Drivers and feature updates start unticked and are named below.
        Windows never restarts this PC by itself.
      </p>
      <ul class="uo-win-choices">
        {choices.map((u) => (
          <li key={u.id}>
            <label class="check">
              <input type="checkbox" checked={picked.has(u.id)} onChange={() => toggle(u.id)} />
              <span>
                <strong>{u.title || u.kb || "Windows update"}</strong>
                <small>
                  {[u.kb, kindWord(u.kind), AGREED.has(u.kind) ? `${kindWord(u.kind)} update — not agreed unless ticked` : ""]
                    .filter(Boolean)
                    .join(" · ")}
                </small>
              </span>
            </label>
          </li>
        ))}
      </ul>
      <div class="uo-win-will">
        <strong>Will be installed ({chosen.length}):</strong>
        {chosen.length ? (
          <ul>
            {chosen.map((u) => (
              <li key={u.id}>{u.title || u.kb || "Windows update"}{u.kb ? ` (${u.kb})` : ""}</li>
            ))}
          </ul>
        ) : (
          <p class="s">Nothing is ticked yet.</p>
        )}
      </div>
      {error && <p class="error" role="alert">{error}</p>}
      <div class="btn-row">
        <button type="submit" class="btn" disabled={busy || !chosen.length}>
          {busy ? "Starting…" : `Install ${chosen.length} Windows update${chosen.length === 1 ? "" : "s"}`}
        </button>
        <button type="button" class="btn secondary" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

function RestartConfirm({
  server,
  close,
  done,
}: {
  server: OvServer;
  close: () => void;
  done: (note: string) => void;
}) {
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function restart(delay: number, what: string) {
    setBusy(true);
    setError("");
    try {
      await op("agent.restart", { host_id: server.host_id, confirm, delay });
      done(what);
      close();
    } catch (err) {
      setError(errMessage(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form class="flow" onSubmit={(e) => (e.preventDefault(), void restart(120, `Restart asked: 2 minutes' notice on ${server.name}.`))}>
      <p>
        Restarting now gives <strong>2 minutes' notice</strong> and can be cancelled at the PC or with Cancel restart.
        Tonight restarts at about 02:00.
      </p>
      <label class="field">
        <span>Type <strong>{server.name}</strong> to confirm</span>
        <input value={confirm} onInput={(e) => setConfirm(e.currentTarget.value)} autocomplete="off" required />
      </label>
      {error && <p class="error" role="alert">{error}</p>}
      <div class="btn-row">
        <button type="submit" class="btn" disabled={busy || confirm !== server.name}>
          {busy ? "Working…" : "Restart now"}
        </button>
        <button
          type="button"
          class="btn secondary"
          disabled={busy || confirm !== server.name}
          onClick={() => void restart(tonightDelay(), `Restart scheduled for tonight (about 02:00) on ${server.name}.`)}
        >
          Tonight
        </button>
        <button type="button" class="btn secondary" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

function WindowsCves({ serverId, kb, cves }: { serverId: string; kb: string; cves?: CvesResult | null }) {
  const rows: CvesItem[] = (cves?.items ?? []).filter(
    (r) =>
      r.server_id === serverId
      && r.state === "waiting"
      && (kb ? r.fixed.includes(kb) : r.package === "Windows"),
  );
  if (!rows.length) return null;
  return (
    <small class="uo-pkg-cves">
      {rows.slice(0, 6).map((r) => (
        <span key={r.cve} class={r.attacked ? "uo-pkg-cve is-attacked" : "uo-pkg-cve"}>{r.cve}</span>
      ))}
    </small>
  );
}

export function WindowsUpdatesPanel({
  server,
  device,
  cves,
  onActed,
  openHref,
  showHeading = true,
  autoAction,
  onAutoDone,
}: {
  server: OvServer;
  device?: Device;
  cves?: CvesResult | null;
  onActed?: () => void;
  openHref?: string;
  showHeading?: boolean;
  autoAction?: AutoAction | null;
  onAutoDone?: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const href = openHref || `/app/devices/${encodeURIComponent(device?.id ?? `host-${server.host_id}`)}`;
  const showOpen = openHref !== "";
  const installActive = !!server.install && ["searching", "downloading", "installing"].includes(server.install.state);
  usePoll(() => onActed?.(), installActive && !!onActed, 5000, false);
  useEffect(() => {
    if (!autoAction) return;
    if (server.windows_sent) {
      if (autoAction.kind === "install" || autoAction.kind === "retry") {
        if (server.can_install !== false) {
          const security = server.updates.filter((u) => !u.app_update && u.kind === "security").length;
          openInstall(security > 0 ? "security" : "all");
        }
      } else if (autoAction.kind === "restart") {
        if (server.restart.required) openRestart();
      }
    }
    onAutoDone?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoAction?.token]);
  if (!server.windows_sent) {
    return (
      <div class="uo-win-body">
        <p>
          Update the OpsDesk app on this PC to see its Windows updates.{" "}
          {showOpen && <a href={href}>Open {server.name}</a>}
        </p>
      </div>
    );
  }
  const updates = server.updates.filter((u) => !u.app_update);
  const appUpdates = server.updates.filter((u) => u.app_update);
  const security = updates.filter((u) => u.kind === "security").length;
  const ordinary = updates.filter((u) => !AGREED.has(u.kind)).length;
  const canInstall = server.can_install !== false;
  const progress = progressText(server);
  const active = installActive;
  async function checkNow() {
    setBusy(true);
    setError("");
    setNote("");
    try {
      await op("agent.updates_check", { host_id: server.host_id });
      setNote("Windows Update was checked.");
      onActed?.();
    } catch (e) {
      setError(errMessage(e));
    } finally {
      setBusy(false);
    }
  }
  async function cancelRestart() {
    setBusy(true);
    setError("");
    setNote("");
    try {
      await op("agent.cancel_power", { host_id: server.host_id });
      setNote("Restart or shutdown cancelled.");
      onActed?.();
    } catch (e) {
      setError(errMessage(e));
    } finally {
      setBusy(false);
    }
  }
  function openInstall(mode: "security" | "all" | "chosen") {
    void ask<void>(`Install Windows updates on ${server.name}?`, (close) => (
      <InstallConfirm
        server={server}
        mode={mode}
        close={() => close()}
        done={() => {
          setNote("Windows update install sent to the PC.");
          onActed?.();
        }}
      />
    ));
  }
  function openRestart() {
    void ask<void>(`Restart ${server.name}?`, (close) => (
      <RestartConfirm
        server={server}
        close={() => close()}
        done={(text) => {
          setNote(text);
          onActed?.();
        }}
      />
    ));
  }
  return (
    <div class="uo-win-body">
      <div class="up-two">
        <div>
          <h2 class="ph-section">{showHeading ? "Windows updates" : "Available updates"}</h2>
          {server.offline && <p class="s">Switched off · last known state {serverWindow(server.checked)} ago.</p>}
          <p class="s">
            {server.checked ? `${server.ok ? "Checked" : "Last check failed"} ${ago(server.checked)}` : "Not checked yet"}
            {server.error ? ` — ${server.error}` : ""}
          </p>
          {server.restart.required && (
            <p>
              <span class="up-t bad">Restart to finish</span>
              {server.restart.since ? <span class="s"> · waiting {waitSince(server.restart.since)}</span> : null}
            </p>
          )}
          {progress && (
            <p class={server.install?.state === "failed" ? "error" : active ? "uo-win-progress" : "s"} role="status">
              {progress}
            </p>
          )}
          {!updates.length && <p class="s">No Windows updates waiting.</p>}
          {appUpdates.map((u) => (
            <p class="s" key={u.id}>{u.title} — update the OpsDesk app from its own menu on this PC.</p>
          ))}
        </div>
        <div>
          <h2 class="ph-section">This PC</h2>
          <p class="s">{server.system || "Windows version unknown"}</p>
          {!server.supported && <p class="warn-text">{server.unsupported_reason || "This Windows version has no support."}</p>}
          {server.active_hours && (
            <p class="s">Active hours {server.active_hours[0]}:00–{server.active_hours[1]}:00 · updates never install by themselves.</p>
          )}
          {canInstall ? (
            <p class="s">No automatic Windows installs yet. {showOpen && <a href={href}>Open {server.name}</a>}</p>
          ) : (
            <p class="s">Updates on this PC are installed in Windows' own settings. {showOpen && <a href={href}>Open {server.name}</a>}</p>
          )}
        </div>
      </div>

      <div class="uo-win-actions">
        <button type="button" class="bt" disabled={busy || active} onClick={() => void checkNow()}>
          {busy ? "Checking…" : "Check now"}
        </button>
        {canInstall && updates.length > 0 && (
          <>
            {security > 0 && (
              <button type="button" class="bt go" disabled={busy || active} onClick={() => openInstall("security")}>
                Install security ({security})…
              </button>
            )}
            {ordinary > 0 && (
              <button type="button" class="bt" disabled={busy || active} onClick={() => openInstall("all")}>
                Install all ({ordinary})…
              </button>
            )}
            <button type="button" class="bt" disabled={busy || active} onClick={() => openInstall("chosen")}>
              Choose…
            </button>
          </>
        )}
        {server.restart.required && (
          <>
            <button type="button" class="bt" disabled={busy || active} onClick={openRestart}>Restart now or tonight…</button>
            <button type="button" class="bt secondary" disabled={busy || active} onClick={() => void cancelRestart()}>Cancel restart</button>
          </>
        )}
      </div>
      {error && <p class="error" role="alert">{error}</p>}
      {note && <p class="ok-note" role="status">{note}</p>}

      {updates.length > 0 && (
        <div class="uo-sub">
          <h2 class="ph-section">Waiting updates</h2>
          <div class="uo-table-wrap">
            <table class="uo-table uo-win-table">
              <thead>
                <tr>
                  <th scope="col">Update</th>
                  <th scope="col">KB</th>
                  <th scope="col">Kind</th>
                  <th scope="col">Size</th>
                  <th scope="col">Restart</th>
                  <th scope="col">Downloaded</th>
                  <th scope="col">Waiting since</th>
                </tr>
              </thead>
              <tbody>
                {updates.map((u: OvUpdate) => (
                  <tr key={u.id || `${u.kb}-${u.title}`}>
                    <td data-label="Update">
                      <strong>{u.title || u.kb || "Unknown update"}</strong>
                      <WindowsCves serverId={server.host_id} kb={u.kb} cves={cves} />
                    </td>
                    <td data-label="KB" class="mono">{u.kb || "—"}</td>
                    <td data-label="Kind">{kindWord(u.kind)}</td>
                    <td data-label="Size">{u.size ? bytes(u.size) : "unknown"}</td>
                    <td data-label="Restart">{u.restart ? "Restart to finish" : "No"}</td>
                    <td data-label="Downloaded">{u.downloaded ? "Yes" : "No"}</td>
                    <td data-label="Waiting since">{u.since ? `${waitSince(u.since)} ago` : "unknown"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
