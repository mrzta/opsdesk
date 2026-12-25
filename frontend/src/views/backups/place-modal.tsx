// Add a backup place (a folder on another disk of a managed Linux server).
import { useEffect, useState } from "preact/hooks";
import { call, read } from "../../api";
import { ask } from "../../modal";
import { useDevices } from "../../store";
import { backupErr, fmtSize, linuxServers, loadBackups } from "./data";
import type { LookResult, Place } from "./types";

function suggestPath(mount: string): string {
  const base = mount === "/" ? "" : mount.replace(/\/+$/, "");
  return `${base}/opsdesk-backups`;
}

export function PlaceForm({
  onSaved,
  onCancel,
  submitLabel = "Add place",
}: {
  onSaved: (placeId: string) => void;
  onCancel?: () => void;
  submitLabel?: string;
}) {
  const { devices } = useDevices();
  const servers = linuxServers(devices);
  const [hostId, setHostId] = useState(() => servers[0]?.host_id ?? "");
  const [path, setPath] = useState("");
  const [look, setLook] = useState<LookResult | null>(null);
  const [looking, setLooking] = useState(false);
  const [lookErr, setLookErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  useEffect(() => {
    if (!hostId && servers[0]?.host_id) setHostId(servers[0].host_id);
  }, [servers.length]);

  useEffect(() => {
    if (!hostId) {
      setLook(null);
      return;
    }
    let alive = true;
    setLooking(true);
    setLookErr("");
    setLook(null);
    read<LookResult>("backup_plans.look", { host_id: hostId }).then(
      (r) => {
        if (!alive) return;
        setLook(r);
        setLooking(false);
      },
      (e) => {
        if (!alive) return;
        setLookErr(backupErr(e));
        setLooking(false);
      },
    );
    return () => {
      alive = false;
    };
  }, [hostId]);

  async function submit(e: Event) {
    e.preventDefault();
    const cleaned = path.trim();
    if (!hostId) {
      setErr("Choose a server.");
      return;
    }
    if (!cleaned.startsWith("/")) {
      setErr("Enter a full folder path starting with /.");
      return;
    }
    setBusy(true);
    setErr("");
    try {
      const r = await call<{ id?: string; place?: Place; message?: string }>("backup_plans.place_add", {
        host_id: hostId,
        path: cleaned,
      });
      await loadBackups();
      onSaved(r.id || r.place?.id || "");
    } catch (e2) {
      setErr(backupErr(e2));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form class="bk-form" onSubmit={submit}>
      <p>Pick a server and a folder on a different physical disk from what you back up.</p>
      {err && <p class="bk-err" role="alert">{err}</p>}
      <label class="field">
        <span>Server</span>
        <select value={hostId} onChange={(e) => setHostId(e.currentTarget.value)} disabled={busy}>
          {servers.length === 0 && <option value="">No Linux servers available</option>}
          {servers.map((d) => (
            <option key={d.host_id} value={d.host_id}>
              {d.name}{d.this_server ? " (this server)" : ""}
            </option>
          ))}
        </select>
      </label>

      {looking && <p class="bk-muted" role="status">Checking disks on this server…</p>}
      {lookErr && <p class="bk-err" role="alert">{lookErr}</p>}
      {look && look.disks.length > 0 && (
        <div class="field">
          <span>Disks on this server (choose one to fill in the folder)</span>
          <ul class="bk-disks" aria-label="Disks">
            {look.disks.map((d) => (
              <li key={d.mount}>
                <button
                  type="button"
                  class="bk-disk-btn"
                  onClick={() => setPath(suggestPath(d.mount))}
                  disabled={busy}
                >
                  <strong>{d.mount}</strong>
                  <small>
                    {fmtSize(d.free)} free of {fmtSize(d.size)}
                    {d.fstype ? ` · ${d.fstype}` : ""}
                    {d.disk.length ? ` · ${d.disk.join(", ")}` : ""}
                  </small>
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}
      {look && !look.tools && (
        <p class="bk-hint">Backup tools will be downloaded on this server automatically the first time a backup runs.</p>
      )}

      <label class="field">
        <span>Folder</span>
        <input
          type="text"
          value={path}
          onInput={(e) => setPath(e.currentTarget.value)}
          placeholder="/mnt/backup/opsdesk"
          autoComplete="off"
          spellcheck={false}
          required
          disabled={busy}
        />
      </label>

      <div class="bk-actions">
        {onCancel && (
          <button type="button" class="bt" disabled={busy} onClick={onCancel}>
            Cancel
          </button>
        )}
        <button type="submit" class="btn" disabled={busy || !hostId || !path.trim()}>
          {busy ? "Adding…" : submitLabel}
        </button>
      </div>
    </form>
  );
}

/** Opens the Add place modal. Resolves to the new place id, or undefined if cancelled. */
export function openAddPlace(): Promise<string | undefined> {
  return ask<string>("Add a place", (close) => (
    <div class="bk-form-mid">
      <PlaceForm onSaved={(id) => close(id)} onCancel={() => close()} />
    </div>
  ));
}
