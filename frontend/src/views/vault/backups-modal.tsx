import { useEffect, useState } from "preact/hooks";
import { Download, RotateCcw, Trash2, X } from "lucide-preact";
import { deleteVaultSlot, fetchVaultBackup, listVaultBackups, restoreVaultBackup } from "./api";
import type { VaultBackup, VaultSlot } from "./types";
import { failText } from "../../crash";

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

function formatTs(ts: string): string {
  // YYYYMMDDTHHMMSSZ -> readable UTC
  if (ts.length !== 16) return ts;
  return `${ts.slice(0, 4)}-${ts.slice(4, 6)}-${ts.slice(6, 8)} ${ts.slice(9, 11)}:${ts.slice(11, 13)}:${ts.slice(13, 15)} UTC`;
}

export function BackupsModal({
  slot,
  onRestored,
  onDeleted,
  onClose,
}: {
  slot: VaultSlot;
  onRestored: () => void;
  onDeleted: () => void;
  onClose: () => void;
}) {
  const [backups, setBackups] = useState<VaultBackup[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleteFile, setDeleteFile] = useState(false);
  const [confirmRestoreTs, setConfirmRestoreTs] = useState("");

  useEffect(() => {
    let alive = true;
    setLoading(true);
    listVaultBackups(slot.id)
      .then((b) => alive && setBackups(b))
      .catch((e) => alive && setErr(failText(e)))
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
  }, [slot.id]);

  const doRestore = async (ts: string) => {
    setBusy(true);
    setErr("");
    try {
      await restoreVaultBackup(slot.id, ts);
      setConfirmRestoreTs("");
      onRestored();
    } catch (e) {
      setErr(failText(e));
    } finally {
      setBusy(false);
    }
  };

  const doDownload = async (ts: string) => {
    setBusy(true);
    setErr("");
    try {
      const blob = await fetchVaultBackup(slot.id, ts);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${slot.name}-${ts}.kdbx`;
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) {
      setErr(failText(e));
    } finally {
      setBusy(false);
    }
  };

  const doDelete = async () => {
    setBusy(true);
    setErr("");
    try {
      await deleteVaultSlot(slot.id, deleteFile);
      onDeleted();
    } catch (e) {
      setErr(failText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div class="vault-modal-backdrop" role="dialog" aria-modal="true" aria-label="Vault backups and settings">
      <div class="vault-modal">
        <div class="vault-modal-head">
          <h2>Backups &amp; vault settings</h2>
          <button type="button" class="btn sm secondary" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        <div class="vault-info-box">
          OpsDesk keeps the last 10 saves plus 1 daily copy for 14 days (including before S3 overwrites).
          OpsDesk&apos;s own server backup does <strong>not</strong> include vaults — keep a separate copy (.kdbx, encrypted JSON, or S3).
        </div>

        <div class="vault-field">
          <label>Saved encrypted copies ({backups.length})</label>
          {loading ? (
            <div class="vault-entry-sub">Loading backups…</div>
          ) : backups.length === 0 ? (
            <div class="vault-entry-sub">No previous versions saved yet.</div>
          ) : (
            <div class="vault-backup-list">
              {backups.map((b) => (
                <div key={b.ts} class="vault-backup-row">
                  <div>
                    <div class="vault-mono">{formatTs(b.ts)}</div>
                    <div class="vault-entry-sub">{formatBytes(b.size)}</div>
                  </div>
                  <div class="vault-row-actions">
                    <button
                      type="button"
                      class="btn sm secondary"
                      disabled={busy}
                      onClick={() => void doDownload(b.ts)}
                    >
                      <Download size={13} /> Download
                    </button>
                    {confirmRestoreTs === b.ts ? (
                      <button
                        type="button"
                        class="btn sm primary"
                        disabled={busy}
                        onClick={() => doRestore(b.ts)}
                      >
                        Confirm restore
                      </button>
                    ) : (
                      <button
                        type="button"
                        class="btn sm secondary"
                        disabled={busy}
                        onClick={() => setConfirmRestoreTs(b.ts)}
                      >
                        <RotateCcw size={13} /> Restore
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div class="vault-sep" />

        <div class="vault-field">
          <label>Remove this vault from OpsDesk</label>
          {!confirmDelete ? (
            <div>
              <button type="button" class="btn sm secondary vault-danger-btn" onClick={() => setConfirmDelete(true)}>
                <Trash2 size={13} /> Remove vault…
              </button>
            </div>
          ) : (
            <div class="vault-warn-box">
              <div>Remove <strong>{slot.name}</strong> from the Vault list?</div>
              <label class="vault-check-inline">
                <input
                  type="checkbox"
                  checked={deleteFile}
                  onChange={(e) => setDeleteFile((e.currentTarget as HTMLInputElement).checked)}
                />{" "}
                {slot.source === "s3"
                  ? "Also delete saved backup copies on this server (S3 file is left untouched)"
                  : "Also delete the encrypted .kdbx file and its backup copies"}
              </label>
              <div class="vault-row-actions">
                <button type="button" class="btn sm secondary" onClick={() => setConfirmDelete(false)}>
                  Cancel
                </button>
                <button type="button" class="btn sm secondary vault-danger-btn" disabled={busy} onClick={doDelete}>
                  {busy ? "Removing…" : "Confirm remove"}
                </button>
              </div>
            </div>
          )}
        </div>

        {err && <div class="vault-error">{err}</div>}
        <div class="vault-modal-foot">
          <button type="button" class="btn secondary" onClick={onClose}>
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
