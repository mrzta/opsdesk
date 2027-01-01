// A backup of another server comes back here: on the page of a new server, and in Settings.
import { useState } from "preact/hooks";
import { ApiFailure, call, uploadBackup } from "./api";
import { confirmed } from "./confirm-you";
import { failText } from "./crash";

export function Restore({ warn, onMoved }: { warn?: string; onMoved: (notes: string[]) => void }) {
  const [backup, setBackup] = useState<{ id: string; clients: number; server: string } | null>(null);
  const [locked, setLocked] = useState<File | null>(null);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  async function run(what: string, fn: () => Promise<void>) {
    setBusy(what);
    setErr("");
    await fn().catch((e) => setErr(failText(e)));
    setBusy("");
  }
  async function choose(input: HTMLInputElement) {
    const file = input.files?.[0];
    input.value = "";
    if (!file) return;
    setPassword("");
    await read(file, "");
  }
  const read = (file: File, password: string) => run("read", async () => {
    try {
      const id = await uploadBackup(file, password);
      const { preview } = await call<{ preview: { clients: number; server: string } }>("backups.preview", { backup_id: id });
      setBackup({ id, clients: preview.clients, server: preview.server });
      setLocked(null);
    } catch (e) {
      if (!(e instanceof ApiFailure) || e.error.code !== "password_needed") throw e;
      setLocked(file);
    }
  });
  return (
    <div class="flow">
      {err && <p class="error" role="alert">{err}</p>}
      {backup ? (
        <>
          <p>
            This backup{backup.server ? ` of ${backup.server}` : ""} has {backup.clients} device{backup.clients === 1 ? "" : "s"}. They keep their keys and addresses, and the admin account becomes the one in the backup.
          </p>
          {warn && <p class="warn">{warn}</p>}
          <p class="muted">Turn the old server's VPN off first: two servers can't share one identity.</p>
          <div class="btn-row">
            <button type="button" class="btn" disabled={!!busy} onClick={() => void run("restore", async () => onMoved((await confirmed(() => call<{ notes: string[] }>("backups.restore", { backup_id: backup.id, ack: true }))).notes))}>{busy === "restore" ? "Restoring…" : "Restore here"}</button>
            <button type="button" class="btn secondary" disabled={!!busy} onClick={() => setBackup(null)}>Cancel</button>
          </div>
        </>
      ) : locked ? (
        <form class="form" onSubmit={(e) => { e.preventDefault(); void read(locked, password); }}>
          <label class="field"><span>Password of this backup</span><input type="text" class="mono" required autocomplete="off" autocapitalize="none" spellcheck={false} value={password} onInput={(e) => setPassword(e.currentTarget.value)} /></label>
          <div class="btn-row">
            <button class="btn" disabled={!!busy}>{busy === "read" ? "Opening…" : "Open"}</button>
            <button type="button" class="btn secondary" disabled={!!busy} onClick={() => { setLocked(null); setErr(""); }}>Cancel</button>
          </div>
        </form>
      ) : (
        <label class="btn secondary file-btn">
          {busy === "read" ? "Reading…" : "Choose the backup file"}
          <input type="file" accept=".gz,.tgz,.locked,application/gzip,application/octet-stream" disabled={!!busy} onChange={(e) => void choose(e.currentTarget)} />
        </label>
      )}
    </div>
  );
}

export function Moved({ notes, href }: { notes: string[]; href: string }) {
  return (
    <div class="flow" aria-live="polite">
      <p>Devices keep their keys and settings. If this server has another public address, point the old name at it, or change the address under Settings, VPN server.</p>
      <p>Is this server at home? Forward the VPN's UDP port to it on your router.</p>
      {notes.map((n) => <p class="muted" key={n}>{n}</p>)}
      <div class="btn-row"><a class="btn" href={href}>Sign in with the account of the old server</a></div>
    </div>
  );
}
