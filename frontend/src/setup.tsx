// First-time setup of a new server: create the VPN, or restore one from a backup. Shown once, after
// the admin account; the server refuses it when there is a VPN already.
import { useEffect, useState } from "preact/hooks";
import { call, IN_APP, read, uploadBackup } from "./api";
import { subnetsOverlap } from "./cidr";
import { failText } from "./crash";
import { APP_NAME } from "./brand";

type Proposal = {
  configured: boolean;
  published_port: string;
  settings: { host: string; port: string; subnet: string; lan_interface: string };
  interfaces: { name: string; network: string }[];
};
type Done = { address: string; port: number; behind_router: boolean; notes: string[] };

const msg = (e: unknown) => (failText(e));

export function SetupView({ user, csrf }: { user: string; csrf: string }) {
  const [p, setP] = useState<Proposal | null>(null);
  const [f, setF] = useState({ host: "", port: "", subnet: "", lan_interface: "" });
  const [busy, setBusy] = useState("");
  const clash = p?.interfaces.find((i) => f.subnet && subnetsOverlap(f.subnet, i.network));
  const [err, setErr] = useState("");
  const [done, setDone] = useState<Done | null>(null);
  const [moved, setMoved] = useState<string[] | null>(null);
  const [backup, setBackup] = useState<{ id: string; clients: number; server: string } | null>(null);
  useEffect(() => {
    document.title = `Set up the VPN · ${APP_NAME}`;
    read<Proposal>("server.settings").then(
      (r) => (r.configured ? location.reload() : (setP(r), setF(r.settings))),
      (e) => setErr(msg(e)),
    );
  }, []);
  async function run(what: string, fn: () => Promise<void>) {
    setBusy(what);
    setErr("");
    try {
      await fn();
    } catch (e) {
      setErr(msg(e));
    } finally {
      setBusy("");
    }
  }
  const create = () => run("create", async () => setDone(await call<Done>("server.setup", f)));
  async function chooseBackup(input: HTMLInputElement) {
    const file = input.files?.[0];
    input.value = "";
    if (!file) return;
    await run("read", async () => {
      const backup_id = await uploadBackup(file);
      const r = await call<{ preview: { clients: number; server: string } }>("backups.preview", { backup_id });
      setBackup({ id: backup_id, clients: r.preview.clients, server: r.preview.server });
    });
  }
  const text = (k: keyof typeof f, label: string, hint: string) => (
    <label class="field" for={`su-${k}`}>
      <span>{label}</span>
      <input id={`su-${k}`} required autoComplete="off" value={f[k]} onInput={(e) => setF({ ...f, [k]: e.currentTarget.value })} />
      <span class="sub">{hint}</span>
    </label>
  );
  return (
    <main class="main setup">
      <p class="brand">{APP_NAME}</p>
      {moved ? (
        <section class="card pad flow" aria-live="polite">
          <h1>Your VPN has moved here</h1>
          <p>Devices keep their profiles. If this server has another public address, point the old name at it, or change the address in Settings.</p>
          <p>Forward the VPN's UDP port to this server on your router, if there is one.</p>
          {moved.map((n) => <p class="muted">{n}</p>)}
          <div class="btn-row"><a class="btn" href={IN_APP ? "/desktop/" : "/login"}>Sign in with the old server's account</a></div>
        </section>
      ) : done ? (
        <section class="card pad flow" aria-live="polite">
          <h1>Your VPN is running</h1>
          <p>This server is {done.address} on the VPN.</p>
          {done.behind_router && (
            <p>
              <strong>One thing left, on your router:</strong> forward UDP port {done.port} to this server, so that devices can connect from outside.
            </p>
          )}
          {done.notes.map((n) => <p class="muted">{n}</p>)}
          <div class="btn-row"><a class="btn" href={IN_APP ? "/desktop/" : "/app"}>Add your first device</a></div>
        </section>
      ) : (
        <>
          <h1>Set up your VPN</h1>
          <p class="muted">This happens once. OpsDesk creates the keys and the private network, turns on DNS with ad blocking, and starts WireGuard.</p>
          {!p && !err && <span class="skeleton" role="status" aria-label="Loading" />}
          {err && <p class="error" role="alert">{err}</p>}
          {p && !backup && (
            <form class="card pad flow" onSubmit={(e) => (e.preventDefault(), void create())}>
              <div class="flow">
                <h2>Networks this server is on</h2>
                {p.interfaces.length === 0 && <p class="muted">No private network was found.</p>}
                <ul class="muted">
                  {p.interfaces.map((i) => <li><strong>{i.name}</strong> {i.network}: {i.name === f.lan_interface ? "your LAN, the way to the internet" : "already in use here"}</li>)}
                </ul>
                {clash && <p class="error" role="alert">The VPN network {f.subnet} overlaps {clash.network} ({clash.name}), which this server already uses. Pick another range under More options.</p>}
                <p class="muted">
                  The <strong>VPN network</strong> ({f.subnet || "…"}) is a separate private range that only WireGuard uses, for your devices.
                  It is picked so it does not overlap any network above; if you change it, keep it clear of them.
                </p>
              </div>
              {text("host", "Public address", "Where devices connect from outside: this server's address, your router's, or a name that points to it. You can change it later.")}
              <details>
                <summary>More options</summary>
                <div class="form-grid">
                  {!p.published_port && text("port", "UDP port", "51820 is WireGuard's usual port.")}
                  {text("subnet", "VPN network", "WireGuard's own private addresses for your devices. Choose it now: it can't be changed later.")}
                  {p.interfaces.length > 1 && <label class="field" for="su-lan">
                    <span>Network interface</span>
                    <select id="su-lan" value={f.lan_interface} onChange={(e) => setF({ ...f, lan_interface: e.currentTarget.value })}>
                      {p.interfaces.map((i) => <option value={i.name}>{i.name} ({i.network})</option>)}
                    </select>
                    <span class="sub">The one that leads to the internet.</span>
                  </label>}
                </div>
              </details>
              <div class="btn-row">
                <button class="btn" type="submit" disabled={!!busy}>{busy === "create" ? "Creating… this can take a minute" : "Create the VPN"}</button>
              </div>
            </form>
          )}
          {p && (
            <section class="card pad flow">
              <h2>Moving from another server?</h2>
              {backup ? (
                <>
                  <p>
                    This backup{backup.server ? ` of ${backup.server}` : ""} has {backup.clients} device{backup.clients === 1 ? "" : "s"}. They keep their keys and addresses, and the admin account becomes the one in the backup.
                  </p>
                  <p class="muted">Turn the old server's VPN off first: two servers can't share one identity.</p>
                  <div class="btn-row">
                    <button type="button" class="btn" disabled={!!busy} onClick={() => void run("restore", async () => {
                      const r = await call<{ notes: string[] }>("backups.restore", { backup_id: backup.id, ack: true });
                      setMoved(r.notes);
                    })}>{busy === "restore" ? "Restoring…" : "Restore it here"}</button>
                    <button type="button" class="btn secondary" disabled={!!busy} onClick={() => setBackup(null)}>Cancel</button>
                  </div>
                </>
              ) : (
                <label class="btn secondary file-btn">
                  {busy === "read" ? "Reading…" : "Restore from a backup…"}
                  <input type="file" id="su-backup" accept=".gz,.tgz,application/gzip" disabled={!!busy} onChange={(e) => void chooseBackup(e.currentTarget)} />
                </label>
              )}
            </section>
          )}
        </>
      )}
      {user && user !== "internal" && (
        <form class="signout" method="post" action="/logout">
          <input type="hidden" name="csrf" value={csrf} />
          <button class="btn-link">Sign out {user}</button>
        </form>
      )}
    </main>
  );
}
