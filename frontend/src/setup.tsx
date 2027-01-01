// First-time setup of a new server: create the VPN, or restore one from a backup. Shown once, after
// the admin account; the server refuses it when there is a VPN already.
import { useEffect, useState } from "preact/hooks";
import { call, read } from "./api";
import { subnetsOverlap } from "./cidr";
import { failText } from "./crash";
import { Mark, Waiting } from "./parts";
import { Moved, Restore } from "./restore";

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
  useEffect(() => {
    document.title = `Set up the VPN · OpsDesk VPN`;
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
  const text = (k: keyof typeof f, label: string, hint: string) => (
    <label class="field" for={`su-${k}`}>
      <span>{label}</span>
      <input id={`su-${k}`} required autoComplete="off" value={f[k]} onInput={(e) => setF({ ...f, [k]: e.currentTarget.value })} />
      <small>{hint}</small>
    </label>
  );
  return (
    <main class="main setup">
      <p class="brand"><Mark />OpsDesk VPN</p>
      {moved ? (
        <section class="card pad flow" aria-live="polite">
          <h1>Your VPN has moved here</h1>
          <Moved notes={moved} href="/login" />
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
          {done.notes.map((n) => <p class="muted" key={n}>{n}</p>)}
          <div class="btn-row"><a class="btn" href="/app">Go to the first steps</a></div>
        </section>
      ) : (
        <>
          <div class="flow tight">
            <h1>Set up your VPN</h1>
            <p class="muted">You do this once. OpsDesk makes the keys and a private network for your devices, turns on DNS with ad blocking, and starts WireGuard.</p>
          </div>
          {!p && !err && <div class="card"><Waiting rows={3} /></div>}
          {err && <p class="error" role="alert">{err}</p>}
          {p && (
            <form class="card pad flow" onSubmit={(e) => (e.preventDefault(), void create())}>
              {text("host", "Public address", "Where devices find this server on the internet: its address, that of your router, or a name that points to it. You can change it later.")}
              {clash && <p class="error" role="alert">The VPN network {f.subnet} has addresses in common with {clash.network} ({clash.name}), which this server already uses. Choose another one under More options.</p>}
              <details open={!!clash}>
                <summary>More options</summary>
                <div class="flow">
                  {!p.published_port && text("port", "UDP port", "51820 is the usual port of WireGuard.")}
                  {text("subnet", "VPN network", "The private addresses that your devices get in the VPN. It may not overlap a network below. It can't be changed later.")}
                  {p.interfaces.length > 1 && <label class="field" for="su-lan">
                    <span>Network interface</span>
                    <select id="su-lan" value={f.lan_interface} onChange={(e) => setF({ ...f, lan_interface: e.currentTarget.value })}>
                      {p.interfaces.map((i) => <option key={i.name} value={i.name}>{i.name} ({i.network})</option>)}
                    </select>
                    <small>The one that leads to the internet.</small>
                  </label>}
                  <div class="field">
                    <span>Networks this server is on</span>
                    {p.interfaces.length ? <ul class="muted">{p.interfaces.map((i) => <li key={i.name}><span class="mono">{i.network}</span> on {i.name}{i.name === f.lan_interface ? ", the way to the internet" : ""}</li>)}</ul> : <p class="muted">No private network was found.</p>}
                  </div>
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
              <p class="muted">Restore its backup instead. Your devices keep working as they are.</p>
              <Restore onMoved={setMoved} />
            </section>
          )}
        </>
      )}
      {user && user !== "internal" && (
        <form class="signout" method="post" action="/logout">
          <input type="hidden" name="csrf" value={csrf} />
          <button class="link">Sign out {user}</button>
        </form>
      )}
    </main>
  );
}
