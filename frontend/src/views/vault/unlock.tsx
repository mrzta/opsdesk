import { useState } from "preact/hooks";
import { Eye, EyeOff, Lock, Upload } from "lucide-preact";
import type { VaultSlot } from "./types";

export function UnlockCard({
  slot,
  busy,
  error,
  onUnlockPassword,
  onImportKdbx,
}: {
  slot: VaultSlot;
  busy: boolean;
  error: string;
  onUnlockPassword: (password: string, keyfile: Uint8Array | null, isCreate: boolean) => Promise<void>;
  onImportKdbx: (file: File, password: string, keyfile: Uint8Array | null) => Promise<void>;
}) {
  const isNew = !slot.initialized;
  const storageError = slot.error;
  const [mode, setMode] = useState<"password" | "import">("password");
  const [password, setPassword] = useState("");
  const [confirmPw, setConfirmPw] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [keyfile, setKeyfile] = useState<Uint8Array | null>(null);
  const [keyfileName, setKeyfileName] = useState("");
  const [importFile, setImportFile] = useState<File | null>(null);
  const [localErr, setLocalErr] = useState("");

  const onKeyfile = async (e: Event) => {
    const input = e.currentTarget as HTMLInputElement;
    const f = input.files?.[0];
    if (!f) {
      setKeyfile(null);
      setKeyfileName("");
      return;
    }
    if (f.size > 4 * 1024 * 1024) {
      setKeyfile(null);
      setKeyfileName("");
      input.value = "";
      setLocalErr("That keyfile is too large.");
      return;
    }
    try {
      const buf = await f.arrayBuffer();
      setKeyfile(new Uint8Array(buf));
      setKeyfileName(f.name);
      setLocalErr("");
    } catch {
      setKeyfile(null);
      setKeyfileName("");
      input.value = "";
      setLocalErr("Could not read that keyfile.");
    }
  };

  const submit = async (e: Event) => {
    e.preventDefault();
    setLocalErr("");
    if (mode === "import") {
      if (!importFile) {
        setLocalErr("Choose a .kdbx file to import.");
        return;
      }
      if (!password) {
        setLocalErr("Enter the master password for that .kdbx file.");
        return;
      }
      await onImportKdbx(importFile, password, keyfile);
      return;
    }
    if (isNew) {
      if (password.length < 8) {
        setLocalErr("Choose a master password of at least 8 characters.");
        return;
      }
      if (password !== confirmPw) {
        setLocalErr("Master passwords do not match.");
        return;
      }
    } else if (!password) {
      setLocalErr("Enter your master password.");
      return;
    }
    await onUnlockPassword(password, keyfile, isNew);
  };

  const shownErr = localErr || error;

  return (
    <div class="vault-unlock-wrap">
      <form class="vault-unlock-card" onSubmit={submit}>
        <div class="vault-head-left">
          <Lock size={20} />
          <div>
            <strong>{slot.name}</strong>
            <div class="vault-entry-sub">
              {slot.source === "s3" ? `S3 · ${slot.s3_bucket}/${slot.s3_key}` : "Stored on this server (encrypted)"}
            </div>
          </div>
        </div>

        {storageError ? (
          <div class="vault-error" role="alert">{storageError}</div>
        ) : (
          <>
        {isNew && (
          <div class="vault-tabs" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={mode === "password"}
              class={`vault-tab ${mode === "password" ? "active" : ""}`}
              onClick={() => setMode("password")}
            >
              Create new vault
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === "import"}
              class={`vault-tab ${mode === "import" ? "active" : ""}`}
              onClick={() => setMode("import")}
            >
              <Upload size={13} /> Import .kdbx
            </button>
          </div>
        )}

        {mode === "import" && (
          <div class="vault-field">
            <label for="vault-kdbx-file">Existing KeePass (.kdbx) file</label>
            <input
              id="vault-kdbx-file"
              type="file"
              accept=".kdbx"
              onChange={(e) => setImportFile((e.currentTarget as HTMLInputElement).files?.[0] ?? null)}
            />
          </div>
        )}

        <div class="vault-field">
          <label for="vault-master-pw">
            {isNew && mode === "password" ? "New master password" : "Master password"}
          </label>
          <div class="vault-secret-row">
            {showPw ? (
              <input
                id="vault-master-pw"
                type="text"
                autoComplete={isNew && mode === "password" ? "new-password" : "off"}
                value={password}
                onInput={(e) => setPassword((e.currentTarget as HTMLInputElement).value)}
                placeholder={isNew ? "Strong passphrase (8+ characters)" : "Enter master password"}
              />
            ) : (
              <input
                id="vault-master-pw"
                type="password"
                autoComplete={isNew && mode === "password" ? "new-password" : "off"}
                value={password}
                onInput={(e) => setPassword((e.currentTarget as HTMLInputElement).value)}
                placeholder={isNew ? "Strong passphrase (8+ characters)" : "Enter master password"}
              />
            )}
            <button
              type="button"
              class="btn sm secondary"
              onClick={() => setShowPw(!showPw)}
              aria-label={showPw ? "Hide password" : "Show password"}
            >
              {showPw ? <EyeOff size={15} /> : <Eye size={15} />}
            </button>
          </div>
        </div>

        {isNew && mode === "password" && (
          <div class="vault-field">
            <label for="vault-master-confirm">Confirm master password</label>
            {showPw ? (
              <input
                id="vault-master-confirm"
                type="text"
                autoComplete="new-password"
                value={confirmPw}
                onInput={(e) => setConfirmPw((e.currentTarget as HTMLInputElement).value)}
              />
            ) : (
              <input
                id="vault-master-confirm"
                type="password"
                autoComplete="new-password"
                value={confirmPw}
                onInput={(e) => setConfirmPw((e.currentTarget as HTMLInputElement).value)}
              />
            )}
          </div>
        )}

        <details class="vault-keyfile" open={keyfileName ? true : undefined}>
          <summary>Use a keyfile</summary>
        <div class="vault-field">
          <label for="vault-keyfile">
            Keyfile (it stays on this device)
          </label>
          <input id="vault-keyfile" type="file" onChange={onKeyfile} />
          {keyfileName && <span class="vault-entry-sub">Selected: {keyfileName}</span>}
        </div>
        </details>

        {shownErr && <div class="vault-error" role="alert">{shownErr}</div>}

        <button type="submit" class="btn primary" disabled={busy}>
          {busy
            ? "Opening…"
            : mode === "import"
              ? "Import & open"
              : isNew
                ? "Create encrypted vault"
                : "Unlock vault"}
        </button>
          </>
        )}
        {storageError && (
          <button type="button" class="btn secondary" onClick={() => location.reload()}>
            Try again
          </button>
        )}
      </form>
    </div>
  );
}
