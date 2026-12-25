import { useState } from "preact/hooks";
import { Check, Copy, Download, Eye, EyeOff, RotateCcw, Trash2, X } from "lucide-preact";
import { copyWithAutoClear } from "./crypto";
import type { VaultEntry, VaultEntryHistoryItem } from "./types";
import { failText } from "../../crash";

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

function formatWhen(iso: string): string {
  if (!iso) return "Unknown time";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

export function EntryHistoryModal({
  entry,
  historyMaxItems,
  historyMaxSize,
  busy,
  onRestore,
  onClear,
  onDownloadAttachment,
  onClose,
}: {
  entry: VaultEntry;
  historyMaxItems: number;
  historyMaxSize: number;
  busy: boolean;
  onRestore: (item: VaultEntryHistoryItem) => Promise<void>;
  onClear: () => Promise<void>;
  onDownloadAttachment: (historyIndex: number, name: string) => void;
  onClose: () => void;
}) {
  const [selected, setSelected] = useState<VaultEntryHistoryItem | null>(entry.history[0] ?? null);
  const [revealPw, setRevealPw] = useState(false);
  const [copied, setCopied] = useState(false);
  const [confirmRestore, setConfirmRestore] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const [err, setErr] = useState("");

  const copyPw = async (pw: string) => {
    const ok = await copyWithAutoClear(pw, 30);
    if (ok) {
      setErr("");
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } else {
      setErr("Could not copy to the clipboard. Check the phone's clipboard permission.");
    }
  };

  const doRestore = async () => {
    if (!selected) return;
    setErr("");
    try {
      await onRestore(selected);
      setConfirmRestore(false);
      onClose();
    } catch (e) {
      setErr(failText(e));
    }
  };

  const doClear = async () => {
    setErr("");
    try {
      await onClear();
      setConfirmClear(false);
      onClose();
    } catch (e) {
      setErr(failText(e));
    }
  };

  const limitNote =
    historyMaxItems >= 0 || historyMaxSize >= 0
      ? [
          historyMaxItems >= 0 ? `max ${historyMaxItems} versions` : "",
          historyMaxSize >= 0 ? `max ${formatBytes(historyMaxSize)}` : "",
        ]
          .filter(Boolean)
          .join(", ")
      : "";

  return (
    <div class="vault-modal-backdrop" role="dialog" aria-modal="true" aria-label="Entry history">
      <div class="vault-modal vault-modal-wide">
        <div class="vault-modal-head">
          <h2>History ({entry.history.length}) — {entry.title}</h2>
          <button type="button" class="btn sm secondary vault-touch" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        {limitNote && (
          <div class="vault-entry-sub">This vault keeps {limitNote} per entry.</div>
        )}

        {entry.history.length === 0 ? (
          <div class="vault-empty">No older versions saved for this entry yet.</div>
        ) : (
          <div class="vault-hist-grid">
            <div class="vault-hist-list">
              {entry.history.map((h) => (
                <button
                  key={`${h.index}-${h.updatedAt}`}
                  type="button"
                  class={`vault-entry-row vault-touch ${selected?.index === h.index ? "active" : ""}`}
                  onClick={() => {
                    setSelected(h);
                    setRevealPw(false);
                    setConfirmRestore(false);
                    setCopied(false);
                  }}
                >
                  <span class="vault-entry-title vault-mono">{formatWhen(h.updatedAt)}</span>
                  <span class="vault-entry-sub">
                    {h.changedFields.length > 0
                      ? `Changed: ${h.changedFields.join(", ")}`
                      : "No differences"}
                  </span>
                </button>
              ))}
            </div>

            {selected && (
              <div class="vault-hist-detail">
                <div class="vault-info-box">
                  Saved {formatWhen(selected.updatedAt)} (read-only).
                  {selected.changedFields.length > 0 && (
                    <> Changed afterwards: {selected.changedFields.join(", ")}.</>
                  )}
                </div>
                <div class="vault-field">
                  <label>Title</label>
                  <div class="vault-ro">{selected.title}</div>
                </div>
                <div class="vault-field">
                  <label>Username</label>
                  <div class="vault-ro">{selected.username || "—"}</div>
                </div>
                <div class="vault-field">
                  <label>Password</label>
                  <div class="vault-secret-row">
                    {revealPw ? (
                      <input type="text" readOnly value={selected.password} aria-label="Historic password" />
                    ) : (
                      <input type="password" readOnly value={selected.password} aria-label="Historic password" />
                    )}
                    <button
                      type="button"
                      class="btn sm secondary vault-touch"
                      onClick={() => setRevealPw(!revealPw)}
                      aria-label={revealPw ? "Hide password" : "Show password"}
                    >
                      {revealPw ? <EyeOff size={14} /> : <Eye size={14} />}
                    </button>
                    <button
                      type="button"
                      class="btn sm secondary vault-touch"
                      onClick={() => copyPw(selected.password)}
                      aria-label="Copy historic password"
                    >
                      {copied ? <Check size={14} /> : <Copy size={14} />}
                    </button>
                  </div>
                </div>
                {selected.url && (
                  <div class="vault-field">
                    <label>Website</label>
                    <div class="vault-ro vault-mono">{selected.url}</div>
                  </div>
                )}
                {selected.tags.length > 0 && (
                  <div class="vault-field">
                    <label>Tags</label>
                    <div class="vault-ro">{selected.tags.join(", ")}</div>
                  </div>
                )}
                {selected.expiresAt && (
                  <div class="vault-field">
                    <label>Expires on</label>
                    <div class="vault-ro">{selected.expiresAt.slice(0, 10)}</div>
                  </div>
                )}
                {selected.customFields.length > 0 && (
                  <div class="vault-field">
                    <label>Custom fields ({selected.customFields.length})</label>
                    <div class="vault-ro">
                      {selected.customFields.map((c) => c.name).join(", ")}
                    </div>
                  </div>
                )}
                {selected.attachments.length > 0 && (
                  <div class="vault-field">
                    <label>Attachments ({selected.attachments.length})</label>
                    {selected.attachments.map((a) => (
                      <div key={a.name} class="vault-backup-row">
                        <span class="vault-mono">
                          {a.name} <span class="vault-entry-sub">({formatBytes(a.size)})</span>
                        </span>
                        <button
                          type="button"
                          class="btn sm secondary vault-touch"
                          onClick={() => onDownloadAttachment(selected.index, a.name)}
                        >
                          <Download size={13} /> Download
                        </button>
                      </div>
                    ))}
                  </div>
                )}
                {selected.notes && (
                  <div class="vault-field">
                    <label>Notes</label>
                    <div class="vault-ro vault-pre">{selected.notes}</div>
                  </div>
                )}

                {selected.matchesCurrent ? (
                  <div class="vault-entry-sub">This version matches the current entry.</div>
                ) : confirmRestore ? (
                  <div class="vault-warn-box">
                    Replace the current entry with this version? The current version will be kept in History.
                    <div class="vault-row-actions">
                      <button type="button" class="btn sm secondary vault-touch" onClick={() => setConfirmRestore(false)}>
                        Cancel
                      </button>
                      <button
                        type="button"
                        class="btn sm primary vault-touch"
                        disabled={busy}
                        onClick={doRestore}
                      >
                        {busy ? "Restoring…" : "Confirm restore"}
                      </button>
                    </div>
                  </div>
                ) : (
                  <div>
                    <button
                      type="button"
                      class="btn sm primary vault-touch"
                      disabled={busy}
                      onClick={() => setConfirmRestore(true)}
                    >
                      <RotateCcw size={13} /> Restore this version
                    </button>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {err && <div class="vault-error">{err}</div>}

        <div class="vault-modal-foot">
          {entry.history.length > 0 && !confirmClear && (
            <button
              type="button"
              class="btn sm secondary vault-danger-btn vault-touch"
              disabled={busy}
              onClick={() => setConfirmClear(true)}
            >
              <Trash2 size={13} /> Clear history
            </button>
          )}
          {confirmClear && (
            <div class="vault-row-actions">
              <span class="vault-entry-sub">Delete all {entry.history.length} older versions?</span>
              <button type="button" class="btn sm secondary vault-touch" onClick={() => setConfirmClear(false)}>
                Cancel
              </button>
              <button
                type="button"
                class="btn sm secondary vault-danger-btn vault-touch"
                disabled={busy}
                onClick={doClear}
              >
                {busy ? "Clearing…" : "Confirm clear"}
              </button>
            </div>
          )}
          <button type="button" class="btn secondary vault-touch" onClick={onClose}>
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
