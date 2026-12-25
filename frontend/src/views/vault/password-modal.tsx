import { useState } from "preact/hooks";
import { Download, Eye, EyeOff, KeyRound, X } from "lucide-preact";
import type { Kdbx } from "kdbxweb";
import {
  changeCredentialsInDb,
  openVaultDb,
  passwordStrength,
  verifyPasswordAgainstDb,
} from "./crypto";
import { fetchVaultBlob, listVaultBackups, VaultConflictError } from "./api";
import { downloadBinaryFile } from "./json-codec";

export function ChangePasswordModal({
  vaultId,
  vaultName,
  db,
  oldBackupBytes,
  mutateAndSave,
  onSuccess,
  onClose,
}: {
  vaultId: string;
  vaultName: string;
  db: Kdbx;
  oldBackupBytes: ArrayBuffer | null;
  mutateAndSave: <T>(mutate: (working: Kdbx) => T | Promise<T>) => Promise<T>; // never replayed by a later merge
  onSuccess: () => void;
  onClose: () => void;
}) {
  const [curPw, setCurPw] = useState("");
  const [curKeyfile, setCurKeyfile] = useState<Uint8Array | null>(null);
  const [curKeyName, setCurKeyName] = useState("");
  const [newPw, setNewPw] = useState("");
  const [confirmPw, setConfirmPw] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [keyMode, setKeyMode] = useState<"keep" | "replace" | "remove">("keep");
  const [newKeyfile, setNewKeyfile] = useState<Uint8Array | null>(null);
  const [newKeyName, setNewKeyName] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [status, setStatus] = useState("");
  const [failedAfterSave, setFailedAfterSave] = useState(false);
  // The file as it was before the change: once saved, the vault page only has the new one.
  const [previous, setPrevious] = useState<ArrayBuffer | null>(null);

  const safeBase = vaultName.replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "") || "vault";
  const strength = passwordStrength(newPw);
  const strengthW =
    strength.score >= 90 ? "w-100" : strength.score >= 65 ? "w-75" : strength.score >= 40 ? "w-50" : "w-25";

  const downloadOldCopy = () => {
    if (!previous) return;
    downloadBinaryFile(`${safeBase}-before-password-change.kdbx`, previous);
  };

  const submit = async (e: Event) => {
    e.preventDefault();
    if (failedAfterSave) return;
    setErr("");
    setStatus("");
    setFailedAfterSave(false);

    if (!curPw && !curKeyfile) {
      setErr("Enter your current master password (and keyfile if used).");
      return;
    }
    if (newPw !== confirmPw) {
      setErr("The new passwords do not match.");
      return;
    }
    const targetKeyfile =
      keyMode === "remove" ? null : keyMode === "replace" ? newKeyfile : curKeyfile;
    if (keyMode === "replace" && !newKeyfile) {
      setErr("Choose the new keyfile, or pick Keep or Remove.");
      return;
    }
    if (!newPw && !targetKeyfile) {
      setErr("A vault must have a master password, a keyfile, or both.");
      return;
    }
    if (newPw && newPw.length < 8) {
      setErr("Choose a new password of at least 8 characters.");
      return;
    }

    setBusy(true);
    let saved = false;
    try {
      setStatus("Checking current password…");
      const ok = await verifyPasswordAgainstDb(db, curPw, curKeyfile);
      if (!ok) {
        setErr("Current master password or keyfile is wrong.");
        setStatus("");
        return;
      }

      // Ensure the server will write a distinct backup of the old file (backups use second-resolution names).
      const before = await listVaultBackups(vaultId);
      const nowSec = new Date().toISOString().replace(/[-:]/g, "").slice(0, 15) + "Z";
      if (before[0]?.ts === nowSec) {
        setStatus("Waiting a moment so a fresh backup copy can be saved…");
        await new Promise((r) => setTimeout(r, 1100));
      }

      setPrevious(oldBackupBytes ? oldBackupBytes.slice(0) : null);
      setStatus("Re-encrypting and saving vault…");
      await mutateAndSave(async (working) => {
        await changeCredentialsInDb(working, newPw, targetKeyfile);
      });
      saved = true;

      // Verify the server actually saved a backup copy of the previous file.
      const after = await listVaultBackups(vaultId);
      if (after.length === 0 || after[0].ts === before[0]?.ts) {
        setErr(
          "The password was changed, but the server kept no copy of the previous file. Download it below to be safe.",
        );
        setFailedAfterSave(true);
        setStatus("");
        return;
      }

      // Re-download the saved file and prove it opens with the new credentials.
      setStatus("Downloading saved file to verify new password…");
      const { data: redownloaded } = await fetchVaultBlob(vaultId);
      if (!redownloaded) {
        setFailedAfterSave(true);
        setErr("The password was changed, but the file could not be read back to check it. Download the previous file below.");
        setStatus("");
        return;
      }
      await openVaultDb(redownloaded, newPw, targetKeyfile);

      setCurPw("");
      setNewPw("");
      setConfirmPw("");
      setCurKeyfile(null);
      setNewKeyfile(null);
      setStatus("");
      onSuccess();
    } catch (ex) {
      const msg = ex instanceof Error ? ex.message : String(ex);
      if (ex instanceof VaultConflictError) {
        setErr("The vault was changed on another device, so the password was not changed. Close this, press Merge & save, then try again.");
      } else if (saved) {
        setErr(`The password was changed, but checking the saved file failed: ${msg} Download the previous file below before you lock this vault.`);
        setFailedAfterSave(true);
      } else {
        setErr(msg);
      }
      setStatus("");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div class="vault-modal-backdrop" role="dialog" aria-modal="true" aria-label="Change master password">
      <form class="vault-modal" onSubmit={submit}>
        <div class="vault-modal-head">
          <h2>Change master password</h2>
          <button type="button" class="btn sm secondary vault-touch" disabled={busy} onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        <div class="vault-warn-box">
          Older backups and exports still open with the <strong>old</strong> password (and old keyfile).
        </div>

        <div class="vault-field">
          <label for="cpw-cur">Current master password</label>
          {showPw ? (
            <input
              id="cpw-cur"
              type="text"
              autoComplete="off"
              value={curPw}
              onInput={(e) => setCurPw((e.currentTarget as HTMLInputElement).value)}
            />
          ) : (
            <input
              id="cpw-cur"
              type="password"
              autoComplete="off"
              value={curPw}
              onInput={(e) => setCurPw((e.currentTarget as HTMLInputElement).value)}
            />
          )}
        </div>

        <div class="vault-field">
          <label for="cpw-cur-kf">
            <KeyRound size={12} /> Current keyfile (if used)
          </label>
          <input
            id="cpw-cur-kf"
            type="file"
            onChange={async (e) => {
              const input = e.currentTarget as HTMLInputElement;
              const f = input.files?.[0];
              if (!f) {
                setCurKeyfile(null);
                setCurKeyName("");
                return;
              }
              if (f.size > 4 * 1024 * 1024) {
                setCurKeyfile(null);
                setCurKeyName("");
                input.value = "";
                setErr("That keyfile is too large.");
                return;
              }
              try {
                setCurKeyfile(new Uint8Array(await f.arrayBuffer()));
                setCurKeyName(f.name);
                setErr("");
              } catch {
                setCurKeyfile(null);
                setCurKeyName("");
                input.value = "";
                setErr("Could not read that keyfile.");
              }
            }}
          />
          {curKeyName && <span class="vault-entry-sub">Selected: {curKeyName}</span>}
        </div>

        <div class="vault-sep" />

        <div class="vault-field">
          <label for="cpw-new">New master password (leave blank only if using a keyfile)</label>
          <div class="vault-secret-row">
            {showPw ? (
              <input
                id="cpw-new"
                type="text"
                autoComplete="new-password"
                value={newPw}
                onInput={(e) => setNewPw((e.currentTarget as HTMLInputElement).value)}
              />
            ) : (
              <input
                id="cpw-new"
                type="password"
                autoComplete="new-password"
                value={newPw}
                onInput={(e) => setNewPw((e.currentTarget as HTMLInputElement).value)}
              />
            )}
            <button
              type="button"
              class="btn sm secondary vault-touch"
              onClick={() => setShowPw(!showPw)}
              aria-label={showPw ? "Hide passwords" : "Show passwords"}
            >
              {showPw ? <EyeOff size={14} /> : <Eye size={14} />}
            </button>
          </div>
          {newPw && (
            <>
              <div class="vault-strength-bar">
                <div class={`vault-strength-fill ${strength.tone} ${strengthW}`} />
              </div>
              <span class="vault-entry-sub">{strength.label}</span>
            </>
          )}
        </div>

        <div class="vault-field">
          <label for="cpw-confirm">Repeat new master password</label>
          {showPw ? (
            <input
              id="cpw-confirm"
              type="text"
              autoComplete="new-password"
              value={confirmPw}
              onInput={(e) => setConfirmPw((e.currentTarget as HTMLInputElement).value)}
            />
          ) : (
            <input
              id="cpw-confirm"
              type="password"
              autoComplete="new-password"
              value={confirmPw}
              onInput={(e) => setConfirmPw((e.currentTarget as HTMLInputElement).value)}
            />
          )}
        </div>

        <div class="vault-field">
          <label for="cpw-kf-mode">Keyfile</label>
          <select
            id="cpw-kf-mode"
            value={keyMode}
            onChange={(e) => setKeyMode((e.currentTarget as HTMLSelectElement).value as "keep" | "replace" | "remove")}
          >
            <option value="keep">Keep current keyfile (if any)</option>
            <option value="replace">Add or replace keyfile</option>
            <option value="remove">Remove keyfile</option>
          </select>
        </div>

        {keyMode === "replace" && (
          <div class="vault-field">
            <label for="cpw-new-kf">New keyfile</label>
            <input
              id="cpw-new-kf"
              type="file"
              onChange={async (e) => {
                const input = e.currentTarget as HTMLInputElement;
                const f = input.files?.[0];
                if (!f) {
                  setNewKeyfile(null);
                  setNewKeyName("");
                  return;
                }
                if (f.size > 4 * 1024 * 1024) {
                  setNewKeyfile(null);
                  setNewKeyName("");
                  input.value = "";
                  setErr("That keyfile is too large.");
                  return;
                }
                try {
                  setNewKeyfile(new Uint8Array(await f.arrayBuffer()));
                  setNewKeyName(f.name);
                  setErr("");
                } catch {
                  setNewKeyfile(null);
                  setNewKeyName("");
                  input.value = "";
                  setErr("Could not read that keyfile.");
                }
              }}
            />
            {newKeyName && <span class="vault-entry-sub">Selected: {newKeyName}</span>}
          </div>
        )}

        {status && <div class="vault-info-box">{status}</div>}
        {err && <div class="vault-error" role="alert">{err}</div>}
        {failedAfterSave && previous && (
          <div class="vault-warn-box">
            <button type="button" class="btn sm secondary vault-touch" onClick={downloadOldCopy}>
              <Download size={13} /> Download the previous file (.kdbx)
            </button>
          </div>
        )}

        <div class="vault-modal-foot">
          <button type="button" class="btn secondary vault-touch" disabled={busy} onClick={onClose}>
            {failedAfterSave ? "Close" : "Cancel"}
          </button>
          {!failedAfterSave && (
            <button type="submit" class="btn primary vault-touch" disabled={busy}>
              {busy ? "Updating…" : "Change password"}
            </button>
          )}
        </div>
      </form>
    </div>
  );
}
