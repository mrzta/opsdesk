import { useState } from "preact/hooks";
import { Download, Upload, X } from "lucide-preact";
import type { Kdbx } from "kdbxweb";
import { saveVaultDb, verifyPasswordAgainstDb } from "./crypto";
import {
  buildPlainExport,
  decryptEnvelope,
  downloadBinaryFile,
  downloadTextFile,
  exportEncryptedJson,
  importIntoDb,
  parseImportJson,
  type ParsedImport,
} from "./json-codec";
import type { VaultSnapshot } from "./types";
import { failText } from "../../crash";

export function ExportImportModal({
  vaultName,
  db,
  snap,
  onImportPayload,
  onClose,
}: {
  vaultName: string;
  db: Kdbx;
  snap: VaultSnapshot;
  onImportPayload: (mutate: (target: Kdbx) => number) => Promise<number>;
  onClose: () => void;
}) {
  const [tab, setTab] = useState<"export" | "import">("export");
  const [format, setFormat] = useState<"enc-json" | "kdbx" | "plain-json">("enc-json");
  const [passphrase, setPassphrase] = useState("");
  const [confirmPlain, setConfirmPlain] = useState("");
  const [plainPw, setPlainPw] = useState("");
  const [plainKeyfile, setPlainKeyfile] = useState<Uint8Array | null>(null);
  const [plainKeyfileName, setPlainKeyfileName] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [ok, setOk] = useState("");

  const [parsed, setParsed] = useState<ParsedImport | null>(null);
  const [importPass, setImportPass] = useState("");
  const [targetGroup, setTargetGroup] = useState("");

  const safeBase = vaultName.replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "") || "vault";

  const doExport = async () => {
    setErr("");
    setOk("");
    setBusy(true);
    try {
      if (format === "kdbx") {
        const buf = await saveVaultDb(db);
        downloadBinaryFile(`${safeBase}.kdbx`, buf);
        setOk("Downloaded encrypted .kdbx file.");
      } else if (format === "enc-json") {
        if (passphrase.length < 8) {
          throw new Error("Enter a passphrase of at least 8 characters.");
        }
        const text = await exportEncryptedJson(snap, passphrase);
        downloadTextFile(`${safeBase}.vault.json.enc`, text);
        setOk("Downloaded encrypted JSON copy.");
        setPassphrase("");
      } else {
        if (confirmPlain !== "EXPORT") {
          throw new Error("Type EXPORT to confirm saving an unencrypted file.");
        }
        const valid = await verifyPasswordAgainstDb(db, plainPw, plainKeyfile);
        if (!valid) {
          throw new Error("Wrong master password or keyfile.");
        }
        const text = JSON.stringify(buildPlainExport(snap), null, 2);
        downloadTextFile(`${safeBase}.plain.json`, text);
        setOk("Downloaded unencrypted JSON. Keep it safe or delete it after use.");
        setPlainPw("");
        setPlainKeyfile(null);
        setPlainKeyfileName("");
        setConfirmPlain("");
      }
    } catch (e) {
      setErr(failText(e));
    } finally {
      setBusy(false);
    }
  };

  const onPickFile = async (e: Event) => {
    setErr("");
    setOk("");
    const file = (e.currentTarget as HTMLInputElement).files?.[0];
    if (!file) return;
    if (file.size > 16 * 1024 * 1024) {
      setErr("JSON file is larger than 16 MiB.");
      return;
    }
    try {
      const text = await file.text();
      setParsed(parseImportJson(text));
    } catch (ex) {
      setParsed(null);
      setErr(ex instanceof Error ? ex.message : String(ex));
    }
  };

  const doImport = async () => {
    if (!parsed) return;
    setErr("");
    setOk("");
    setBusy(true);
    try {
      const payload =
        parsed.kind === "encrypted" ? await decryptEnvelope(parsed.envelope, importPass) : parsed.data;
      const added = await onImportPayload((target) =>
        importIntoDb(target, payload, targetGroup.trim() || undefined),
      );
      setOk(`Imported ${added} entr${added === 1 ? "y" : "ies"} and saved.`);
      setParsed(null);
      setImportPass("");
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : String(ex));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div class="vault-modal-backdrop" role="dialog" aria-modal="true" aria-label="Export or import vault">
      <div class="vault-modal">
        <div class="vault-modal-head">
          <h2>Export / Import</h2>
          <button type="button" class="btn sm secondary" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>
        <div class="vault-tabs" role="tablist">
          <button
            type="button"
            class={`vault-tab ${tab === "export" ? "active" : ""}`}
            onClick={() => {
              setTab("export");
              setErr("");
              setOk("");
            }}
          >
            <Download size={13} /> Export
          </button>
          <button
            type="button"
            class={`vault-tab ${tab === "import" ? "active" : ""}`}
            onClick={() => {
              setTab("import");
              setErr("");
              setOk("");
            }}
          >
            <Upload size={13} /> Import JSON
          </button>
        </div>

        {tab === "export" ? (
          <>
            <div class="vault-info-box">
              Files are built right in your browser. Unencrypted passwords are never sent to OpsDesk.
            </div>
            <div class="vault-field">
              <label for="vault-export-fmt">Format</label>
              <select
                id="vault-export-fmt"
                value={format}
                onChange={(e) => {
                  setFormat((e.currentTarget as HTMLSelectElement).value as "enc-json" | "kdbx" | "plain-json");
                  setErr("");
                }}
              >
                <option value="enc-json">Encrypted JSON (.vault.json.enc — recommended)</option>
                <option value="kdbx">KeePass file (.kdbx — includes attachments)</option>
                <option value="plain-json">Unencrypted JSON (not recommended)</option>
              </select>
            </div>
            {format !== "kdbx" && snap.attachmentCount > 0 && (
              <div class="vault-warn-box">
                JSON export does not include {snap.attachmentCount} attachment
                {snap.attachmentCount === 1 ? "" : "s"}. Use <strong>.kdbx</strong> to keep attachments.
              </div>
            )}
            {format === "enc-json" && (
              <div class="vault-field">
                <label for="vault-enc-pass">Passphrase to lock this export</label>
                <input
                  id="vault-enc-pass"
                  type="password"
                  autoComplete="new-password"
                  value={passphrase}
                  onInput={(e) => setPassphrase((e.currentTarget as HTMLInputElement).value)}
                  placeholder="At least 8 characters"
                />
              </div>
            )}
            {format === "plain-json" && (
              <>
                <div class="vault-warn-box">
                  <strong>Warning:</strong> This file is not encrypted. Anyone who opens it can read every password.
                </div>
                <div class="vault-field">
                  <label for="vault-plain-pw">Confirm your master password</label>
                  <input
                    id="vault-plain-pw"
                    type="password"
                    autoComplete="off"
                    value={plainPw}
                    onInput={(e) => setPlainPw((e.currentTarget as HTMLInputElement).value)}
                  />
                </div>
                <div class="vault-field">
                  <label for="vault-plain-kf">Keyfile (if this vault uses one)</label>
                  <input
                    id="vault-plain-kf"
                    type="file"
                    onChange={async (e) => {
                      const input = e.currentTarget as HTMLInputElement;
                      const f = input.files?.[0];
                      if (!f) {
                        setPlainKeyfile(null);
                        setPlainKeyfileName("");
                        return;
                      }
                      if (f.size > 4 * 1024 * 1024) {
                        setPlainKeyfile(null);
                        setPlainKeyfileName("");
                        input.value = "";
                        setErr("That keyfile is too large.");
                        return;
                      }
                      try {
                        setPlainKeyfile(new Uint8Array(await f.arrayBuffer()));
                        setPlainKeyfileName(f.name);
                        setErr("");
                      } catch {
                        setPlainKeyfile(null);
                        setPlainKeyfileName("");
                        input.value = "";
                        setErr("Could not read that keyfile.");
                      }
                    }}
                  />
                  {plainKeyfileName && <span class="vault-entry-sub">Selected: {plainKeyfileName}</span>}
                </div>
                <div class="vault-field">
                  <label for="vault-plain-confirm">Type EXPORT to confirm</label>
                  <input
                    id="vault-plain-confirm"
                    type="text"
                    autoComplete="off"
                    value={confirmPlain}
                    onInput={(e) => setConfirmPlain((e.currentTarget as HTMLInputElement).value)}
                    placeholder="EXPORT"
                  />
                </div>
              </>
            )}
            {err && <div class="vault-error" role="alert">{err}</div>}
            {ok && <div class="vault-info-box">{ok}</div>}
            <div class="vault-modal-foot">
              <button type="button" class="btn secondary" onClick={onClose}>
                Close
              </button>
              <button
                type="button"
                class={`btn ${format === "plain-json" ? "vault-danger-btn" : "primary"}`}
                disabled={busy}
                onClick={doExport}
              >
                {busy ? "Working…" : format === "plain-json" ? "Download unencrypted JSON" : "Download export"}
              </button>
            </div>
          </>
        ) : (
          <>
            <div class="vault-info-box">
              Accepts OpsDesk JSON (encrypted or unencrypted) and Bitwarden JSON exports. Nested folders are kept.
            </div>
            <div class="vault-field">
              <label for="vault-import-file">JSON file</label>
              <input id="vault-import-file" type="file" accept=".json,.enc,application/json" onChange={onPickFile} />
            </div>
            {parsed && parsed.kind === "encrypted" && (
              <div class="vault-field">
                <label for="vault-import-pass">Passphrase for this export</label>
                <input
                  id="vault-import-pass"
                  type="password"
                  autoComplete="off"
                  value={importPass}
                  onInput={(e) => setImportPass((e.currentTarget as HTMLInputElement).value)}
                />
              </div>
            )}
            {parsed && parsed.kind === "plain" && parsed.warnings.length > 0 && (
              <div class="vault-warn-box">
                {parsed.warnings.map((w, i) => (
                  <div key={i}>{w}</div>
                ))}
              </div>
            )}
            {parsed && (
              <>
                <div class="vault-info-box">
                  {parsed.kind === "encrypted"
                    ? "Encrypted OpsDesk JSON detected. Enter its passphrase to import."
                    : `Ready to import ${parsed.data.entries.length} entries across ${parsed.data.groups.length} folders.`}
                </div>
                <div class="vault-field">
                  <label for="vault-import-group">Put everything inside a new folder (optional)</label>
                  <input
                    id="vault-import-group"
                    type="text"
                    value={targetGroup}
                    onInput={(e) => setTargetGroup((e.currentTarget as HTMLInputElement).value)}
                    placeholder="Leave blank to keep original folders"
                  />
                </div>
              </>
            )}
            {err && <div class="vault-error" role="alert">{err}</div>}
            {ok && <div class="vault-info-box">{ok}</div>}
            <div class="vault-modal-foot">
              <button type="button" class="btn secondary" onClick={onClose}>
                Close
              </button>
              <button type="button" class="btn primary" disabled={!parsed || busy} onClick={doImport}>
                {busy ? "Importing…" : "Import into vault"}
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
