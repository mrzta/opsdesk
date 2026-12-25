// Recovery key display, Copy/Save actions, and the "I have kept it outside OpsDesk" confirmation.
import { Check, Copy, Download } from "lucide-preact";
import { useState } from "preact/hooks";
import { call, saveText } from "../../api";
import { confirmed } from "../../confirm-you";
import { copyText } from "../../crash";
import { ask } from "../../modal";
import { backupErr, loadBackups } from "./data";

export function RecoveryKeyPanel({
  saved,
  onConfirmed,
  initialKey = "",
  allowClose,
}: {
  saved: boolean;
  onConfirmed?: () => void;
  initialKey?: string;
  allowClose?: () => void;
}) {
  const [key, setKey] = useState(initialKey);
  const [loading, setLoading] = useState(false);
  const [copied, setCopied] = useState(false);
  const [ticked, setTicked] = useState(saved);
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState("");

  async function reveal() {
    setLoading(true);
    setErr("");
    try {
      const r = await confirmed(() => call<{ key: string }>("backup_plans.key", {}));
      setKey(r.key);
    } catch (e) {
      setErr(backupErr(e));
    } finally {
      setLoading(false);
    }
  }

  async function copy() {
    if (!key) return;
    if (await copyText(key)) {
      setCopied(true);
      setTimeout(() => setCopied(false), 2500);
    }
  }

  function saveFile() {
    if (!key) return;
    const text = `OpsDesk backup recovery key\n\n${key}\n\nKeep this file somewhere outside OpsDesk.\nWithout it nobody can open your backups, not even OpsDesk on a new server.\n`;
    saveText("opsdesk-recovery-key.txt", text, "text/plain");
  }

  async function markSaved() {
    setSaving(true);
    setErr("");
    try {
      await call("backup_plans.key_saved", {});
      await loadBackups();
      onConfirmed?.();
      allowClose?.();
    } catch (e) {
      setErr(backupErr(e));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div class="bk-form">
      <p class="bk-key-why">
        Without it nobody can open your backups, not even OpsDesk on a new server.
      </p>
      {err && <p class="bk-err" role="alert">{err}</p>}
      {!key ? (
        <div class="bk-inline">
          <button type="button" class="btn" disabled={loading} onClick={() => void reveal()}>
            {loading ? "Loading…" : "Show recovery key"}
          </button>
        </div>
      ) : (
        <div class="bk-keybox">
          <code class="bk-keyvalue" aria-label="Recovery key">{key}</code>
          <div class="bk-inline">
            <button type="button" class="bt" onClick={() => void copy()}>
              {copied ? <Check size={15} aria-hidden="true" /> : <Copy size={15} aria-hidden="true" />}
              <span>{copied ? "Copied" : "Copy"}</span>
            </button>
            <button type="button" class="bt" onClick={saveFile}>
              <Download size={15} aria-hidden="true" />
              <span>Save as file</span>
            </button>
          </div>
        </div>
      )}
      {!saved && (
        <>
          <label class="bk-key-tick">
            <input
              type="checkbox"
              checked={ticked}
              onChange={(e) => setTicked(e.currentTarget.checked)}
            />
            <span>I have kept it outside OpsDesk</span>
          </label>
          <div class="bk-actions">
            {allowClose && (
              <button type="button" class="bt" disabled={saving} onClick={allowClose}>
                Not yet
              </button>
            )}
            <button
              type="button"
              class="btn"
              disabled={!ticked || saving || !key}
              onClick={() => void markSaved()}
            >
              {saving ? "Saving…" : "Continue"}
            </button>
          </div>
        </>
      )}
      {saved && allowClose && (
        <div class="bk-actions">
          <button type="button" class="btn" onClick={allowClose}>Done</button>
        </div>
      )}
    </div>
  );
}

/** Shows the recovery key window (either to save it for the first time, or to look at it again). */
export async function openRecoveryKey(saved: boolean, initialKey = ""): Promise<boolean> {
  let key = initialKey;
  if (!key) {
    try {
      const r = await confirmed(() => call<{ key: string }>("backup_plans.key", {}));
      key = r.key;
    } catch (e) {
      const code = (e as { error?: { code?: string } })?.error?.code;
      if (code === "confirm_cancelled" || code === "confirm_needed") return false;
      throw e;
    }
  }
  const done = await ask<boolean>(
    saved ? "Recovery key" : "Save your recovery key",
    (close) => (
      <div class="bk-form-mid">
        <RecoveryKeyPanel
          saved={saved}
          initialKey={key}
          onConfirmed={() => close(true)}
          allowClose={() => close(saved)}
        />
      </div>
    ),
  );
  return !!done;
}
