// Exit nodes: which servers let devices out through their own internet connection or into their LAN,
// and which device uses which exit. The two are separate: a device keeps the LAN whatever its exit.
import { usePoll } from "../../poll";
import { useCallback, useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { Skeleton } from "../../ui";
import { PanelError, St } from "../dash/bits";
import { AddProvider, offersOf, removeProvider } from "./provider";
import { Confirm, errMessage, op, Status, useAction } from "./common";

type Node = {
  name: string;
  exit: boolean;
  lans: string[];
  alive: boolean;
  lost: number;
  devices: string[];
  provider?: string; // "pia" or "file": a public VPN, not one of your servers
  place?: string;
  problem?: string;
};
export type Links = {
  nodes: Node[];
  exits: Record<string, string>;
  lans: { net: string; via: string; nodes: string[] }[];
  own: string[];
  fallback: string[];
  home: string[];
  dns: Record<string, { ok: boolean; text: string }>;
  servers: string[];
  devices: { name: string; full: boolean }[];
};
type Act = ReturnType<typeof useAction>;

export const readLinks = () => read<Links>("links.list");
export const setExit = (device: string, node: string) => op<{ new_config: boolean }>("links.set_exit", { device, node });
const setFallback = (device: string, node: string, fallback: boolean) => op("links.set_exit", { device, node, fallback });

/** What a device with an exit node does while that node does not answer. */
export function IfDown({ links, device, busy, save }: { links: Links; device: string; busy: boolean; save: (fn: () => Promise<unknown>, note: string) => void }) {
  const node = links.exits[device];
  if (!node) return null;
  return (
    <label class="if-down">
      <span>If {node} stops answering</span>
      <select
        value={links.fallback.includes(device) ? "home" : "block"}
        disabled={busy}
        onChange={(e) => {
          const home = e.currentTarget.value === "home";
          save(() => setFallback(device, node, home), home ? `${device} uses this server's internet connection while ${node} is not answering.` : `${device} has no internet while ${node} is not answering.`);
        }}
      >
        <option value="block">Block its internet</option>
        <option value="home">Use this server's internet</option>
      </select>
    </label>
  );
}

export const exitNote = (device: string, node: string, fresh: boolean) =>
  `${device}'s internet now goes out through ${node || "this server"}.${fresh ? " Load its config on the device again (scan its QR code): until then it only sends VPN traffic." : ""}`;

/** What one server offers. It is asked first: only what it can really do is shown. */
function Offer({ name, now, act, close }: { name: string; now?: Node; act: Act; close: () => void }) {
  const [facts, setFacts] = useState<{ exit_ok: boolean; lans: string[] } | null>(null);
  const [error, setError] = useState("");
  const [exit, setExitOn] = useState(now?.exit ?? false);
  const [lans, setLans] = useState<string[]>(now?.lans ?? []);
  useEffect(() => {
    read<{ exit_ok: boolean; lans: string[] }>("links.node_facts", { name }).then(setFacts, (e) => setError(errMessage(e)));
  }, [name]);
  if (error) return <p class="error" role="alert">{error}</p>;
  if (!facts) return <p class="muted" role="status">Asking {name} what it can offer…</p>;
  const all = [...new Set([...facts.lans, ...lans])];
  return (
    <form
      class="net-form"
      onSubmit={async (e) => {
        e.preventDefault();
        const r = await act.run(
          () => op<{ note: string }>("links.set_node", { name, exit, lans }),
          (x) => x.note || (exit || lans.length ? `${name} is set up.` : `${name} offers nothing any more.`),
        );
        if (r) close();
      }}
    >
      <label class="check">
        <input type="checkbox" checked={exit} disabled={!facts.exit_ok && !exit} onChange={(e) => setExitOn(e.currentTarget.checked)} />
        <span>Exit node: devices you choose can use its internet connection</span>
      </label>
      {!facts.exit_ok && <p class="muted">{name} sends its own internet traffic through the VPN, so it can't be an exit node.</p>}
      {all.map((n) => (
        <label class="check" key={n}>
          <input type="checkbox" checked={lans.includes(n)} onChange={(e) => setLans(e.currentTarget.checked ? [...lans, n] : lans.filter((x) => x !== n))} />
          <span>Offer its local network <span class="mono">{n}</span></span>
        </label>
      ))}
      {!all.length && <p class="muted">It is on no private network, so it has no LAN to offer.</p>}
      {now?.exit && !exit && now.devices.length > 0 && <p class="muted">{now.devices.join(", ")} will use this server's internet connection again.</p>}
      <div class="btn-row">
        <button class="btn" type="submit" disabled={act.busy}>{act.busy ? "Setting up…" : "Save"}</button>
        <button class="btn secondary" type="button" onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function ExitsView() {
  const [d, setD] = useState<Links | null>(null);
  const [error, setError] = useState("");
  const [open, setOpen] = useState("");
  const [adding, setAdding] = useState(false);
  const load = useCallback(() => readLinks().then((r) => (setD(r), setError("")), (e) => setError(errMessage(e))), []);
  const action = useAction();
  const act: Act = { ...action, run: (fn, done) => action.run(async () => { const r = await fn(); await load(); return r; }, done) };
  usePoll(load, true, 20000); // a node that stops answering shows by itself
  const exits = d?.nodes.filter((n) => n.exit) ?? [];
  const rest = d?.servers.filter((s) => !d.nodes.some((n) => n.name === s)) ?? [];
  return (
    <div class="vpn-body">
      <p class="s">Choose per device where its internet traffic comes out. Your LAN stays reachable either way.</p>
      <Status error={act.error} note={act.note} />
      {error && <PanelError what="Exit nodes" message={error} retry={() => void load()} />}
      {!d && !error && <Skeleton />}
      {d && (
        <div class="grid12">
          <div class="w8 col">
            <section class="pn" aria-label="Devices">
              <div class="pn-h"><h2 class="ph-section">Devices</h2><span class="s">Where their internet traffic comes out</span></div>
              {!exits.length && <p class="muted pb">No exit node yet. Turn on a server or add a public VPN, then choose which devices use it.</p>}
              <ul class="rows">
                {d.devices.map((x) => {
                  const at = d.exits[x.name] ?? "";
                  const gone = !!at && !exits.some((n) => n.name === at && !n.lost);
                  const home = d.home.includes(x.name);
                  const dns = gone ? undefined : d.dns[x.name];
                  return (
                    <li key={x.name} class="exit-device">
                      <span class="two">
                        <strong>{x.name}</strong>
                        <small class={gone && !home ? "bad" : ""}>{home ? `Out through this server until ${at} answers again` : gone ? `${at} is not answering, so its internet is blocked` : at ? `Out through ${at}` : x.full ? "Out through this server (full VPN)" : "Straight out from the device; only VPN traffic comes here"}</small>
                        {dns && <small class={dns.ok ? "" : "bad"}>{dns.text}</small>}
                      </span>
                      {(exits.length > 0 || at) && (
                        <select
                          aria-label={`Exit node for ${x.name}`}
                          value={at}
                          disabled={act.busy}
                          onChange={(e) => {
                            const node = e.currentTarget.value;
                            void act.run(() => setExit(x.name, node), (r) => exitNote(x.name, node, r.new_config));
                          }}
                        >
                          <option value="">No exit node</option>
                          {at && !exits.some((n) => n.name === at) && <option value={at}>{at} (gone)</option>}
                          {exits.map((n) => <option key={n.name} value={n.name}>{n.name}</option>)}
                        </select>
                      )}
                      <IfDown links={d} device={x.name} busy={act.busy} save={(fn, note) => void act.run(fn, () => note)} />
                    </li>
                  );
                })}
              </ul>
            </section>
            <section class="pn" aria-label="Local networks">
              <div class="pn-h"><h2 class="ph-section">Local networks</h2><span class="s">The next one takes over when one stops answering</span></div>
              <ul class="rows">
                {d.lans.map((l) => (
                  <li key={l.net}>
                    <span class="two">
                      <strong class="mono">{l.net}</strong>
                      <small>{l.via ? `Through ${l.via}` : "Reached by this server directly"}{l.nodes.filter((n) => n !== l.via).length > 0 && `, standby: ${l.nodes.filter((n) => n !== l.via).join(", ")}`}</small>
                    </span>
                  </li>
                ))}
                {!d.lans.length && <li><span class="muted">No server offers its local network. This server's own LAN is under <a href="/app/network/vpn/lan">Local network</a>.</span></li>}
              </ul>
            </section>
          </div>
          <div class="w4 col">
            <section class="pn" aria-label="Servers">
              <div class="pn-h"><h2 class="ph-section">Exit nodes</h2><span class="s">Your servers and public VPNs</span></div>
              {adding ? (
                <AddProvider kit={{ form: "net-form", field: "field", muted: "muted", error: "error", row: "btn-row", go: "btn", no: "btn secondary" }} act={act} close={() => setAdding(false)} />
              ) : (
                <div class="btn-row"><button type="button" class="btn secondary" data-plus="Public VPN" onClick={() => setAdding(true)}>Add a public VPN</button></div>
              )}
              <ul class="rows">
                {d.nodes.map((n) => (
                  <li key={n.name} class="link-node">
                    <div class="link-row">
                      <span class="two">
                        <strong>{n.name}</strong>
                        <small>{offersOf(n)}</small>
                        {n.problem && <small class="bad">{n.problem}</small>}
                      </span>
                      <St tone={n.lost ? "bad" : n.alive ? "ok" : "warn"}>{n.lost ? "Not answering" : n.alive ? "Answering" : "Connecting"}</St>
                    </div>
                    {open === n.name ? (
                      <Offer name={n.name} now={n} act={act} close={() => setOpen("")} />
                    ) : (
                      <div class="btn-row">
                        {!n.provider && <button type="button" class="btn secondary" onClick={() => setOpen(n.name)}>Change</button>}
                        <Confirm label={n.provider ? "Remove" : "Turn off"} title={`${n.provider ? "Remove" : "Turn off"} ${n.name}?`} confirmLabel={n.provider ? "Remove" : "Turn off"} secondary busy={act.busy} onConfirm={async () => void (await act.run(() => (n.provider ? removeProvider(n.name).then(() => ({ note: `${n.name} is removed.` })) : op<{ note: string }>("links.set_node", { name: n.name, exit: false, lans: [] })), (r) => r.note || `${n.name} offers nothing any more.`))}>
                          {n.devices.length ? `${n.devices.join(", ")} will use this server's internet connection again.` : "No device uses it as exit node."}
                        </Confirm>
                      </div>
                    )}
                  </li>
                ))}
                {rest.map((s) => (
                  <li key={s} class="link-node">
                    <div class="link-row">
                      <span class="two"><strong>{s}</strong><small>Offers nothing</small></span>
                      {open !== s && <button type="button" class="btn secondary" data-plus={s === rest[0] ? "Exit node" : undefined} onClick={() => setOpen(s)}>Set up</button>}
                    </div>
                    {open === s && <Offer name={s} act={act} close={() => setOpen("")} />}
                  </li>
                ))}
                {!d.servers.length && <li><span class="muted">No Linux server yet. A public VPN works without one.</span></li>}
              </ul>
              <p class="muted pb">Their own traffic and the services they host are not touched. An exit node can see where its devices connect, so use servers and VPN providers you trust.</p>
            </section>
          </div>
        </div>
      )}
    </div>
  );
}
