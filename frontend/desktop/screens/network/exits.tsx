// The exit nodes: servers on the left, what the chosen one offers on the right, then the offered networks.
import { useState } from "preact/hooks";
import { openPage } from "../../nav";
import { fallbackNote, setFallback, setNode, type LinkNode, type Links } from "./data";
import { Offer } from "./offer";
import { Failed, Menu, menuPoint, moveRow, sure, type Act, type MenuAt } from "./parts";

type Server = { name: string; node?: LinkNode };

function health(s: Server) {
  if (!s.node) return { tone: "idle", label: "Offers nothing" };
  if (s.node.lost) return { tone: "bad", label: "Not answering" };
  return s.node.alive ? { tone: "good", label: "Answering" } : { tone: "warn", label: "Connecting" };
}

const offers = (n?: LinkNode) => (n ? [n.exit && "Exit node", ...n.lans].filter(Boolean).join(", ") : "");

export function Exits({ links, error, retry, act }: { links: Links | null; error: string; retry: () => void; act: Act }) {
  const [picked, setPicked] = useState("");
  const [editing, setEditing] = useState("");
  const [menu, setMenu] = useState<MenuAt | null>(null);
  if (!links) return error ? <Failed message={error} retry={retry} /> : <p class="dk-muted" role="status">Loading exit nodes…</p>;

  const servers: Server[] = [
    ...[...links.nodes].sort((a, b) => Number(!!b.lost) - Number(!!a.lost) || a.name.localeCompare(b.name)).map((n) => ({ name: n.name, node: n })),
    ...links.servers.filter((s) => !links.nodes.some((n) => n.name === s)).map((name) => ({ name })),
  ];
  const current: Server | undefined = servers.find((s) => s.name === picked) ?? servers[0];
  const unused = servers.find((s) => !s.node);
  const edit = (name: string) => (setPicked(name), setEditing(name));
  const choose = (name: string) => (setPicked(name), setEditing(""));

  async function turnOff(s: Server) {
    const n = s.node;
    if (!n || act.busy) return;
    const text = n.devices.length ? `${n.devices.join(", ")} will use this server's internet connection again.` : "No device uses it as exit node.";
    if (!(await sure(`Turn off ${n.name}?`, text, "Turn off"))) return;
    setEditing("");
    await act.run(() => setNode(n.name, false, []), (r) => r.note || `${n.name} offers nothing any more.`);
  }

  function openMenu(e: MouseEvent, s: Server) {
    e.preventDefault();
    setPicked(s.name);
    setMenu({
      ...menuPoint(e),
      title: s.name,
      items: [
        { label: s.node ? "Change" : "Set up", run: () => edit(s.name) },
        ...(s.node ? [{ label: "Turn off", off: act.busy, run: () => void turnOff(s) }] : []),
      ],
    });
  }

  if (!current) {
    return (
      <div class="dk-part">
        <p class="dk-muted">Add a Linux server first: only managed servers can be exit nodes.</p>
        <button type="button" class="dk-btn primary" onClick={() => openPage("/add")}>Add a server</button>
      </div>
    );
  }
  return (
    <>
      {error && <Failed message={error} retry={retry} />}
      {!links.nodes.some((n) => n.exit) && <p class="dk-muted">No exit node yet. Set one up here, then choose which devices use it under Devices.</p>}
      <div class="ph-split">
        <div class="nt-side">
          <ul class="nt-list" role="listbox" aria-label="Servers">
            {servers.map((s, i) => (
              <li
                key={s.name}
                data-row
                role="option"
                aria-selected={current.name === s.name}
                class={current.name === s.name ? "on" : ""}
                tabIndex={current.name === s.name ? 0 : -1}
                title={`${s.name}: ${health(s).label}`}
                onClick={() => choose(s.name)}
                onContextMenu={(e) => openMenu(e, s)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") edit(s.name);
                  else if (e.key === "Delete") void turnOff(s);
                  else if (e.key === "Escape") setEditing("");
                  else {
                    const to = moveRow(e, i, servers.length);
                    if (to !== null) choose(servers[to].name);
                  }
                }}
              >
                <span class={`nt-dot ${health(s).tone}`} aria-hidden="true" />
                <span class="nt-cut">{s.name}</span>
                <small class="nt-cut">{s.node ? offers(s.node) : "Offers nothing"}</small>
                {s.node && <span class="nt-phone-health" aria-label={`State: ${health(s).label}`}>{health(s).label}</span>}
              </li>
            ))}
          </ul>
          {unused && <button type="button" class="dk-btn" data-plus="Exit node" onClick={() => edit(unused.name)}>Set up a server</button>}
        </div>
        <section class="nt-detail" aria-label={current.name}>
          <div class="nt-head">
            <h2 class="ph-section">{current.name}</h2>
            <span class={health(current).tone}>{health(current).label}</span>
          </div>
          {editing === current.name ? (
            <Offer key={current.name} name={current.name} now={current.node} act={act} close={() => setEditing("")} />
          ) : (
            <>
              <p class="dk-muted">{current.node ? `Offers: ${offers(current.node)}` : "It offers nothing to VPN devices."}</p>
              <div class="nt-head">
                <button type="button" class="dk-btn primary" onClick={() => edit(current.name)}>{current.node ? "Change" : "Set up"}</button>
                {current.node && <button type="button" class="dk-btn" disabled={act.busy} onClick={() => void turnOff(current)}>Turn off</button>}
              </div>
              {current.node?.exit && <Using links={links} node={current.name} act={act} />}
            </>
          )}
        </section>
      </div>
      <h2 class="ph-section">Local networks offered by servers</h2>
      {links.lans.length ? (
        <table class="nt-table nt-t-lans">
          <thead><tr><th>Network</th><th>Reached through</th><th>Standby</th></tr></thead>
          <tbody>
            {links.lans.map((l) => {
              const standby = l.nodes.filter((n) => n !== l.via).join(", ");
              return (
                <tr key={l.net}>
                  <td>{l.net}</td>
                  <td data-label="Reached through" title={l.via}>{l.via || "This server, directly"}</td>
                  <td data-label="Standby" title={standby}>{standby || "—"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      ) : (
        <p class="dk-muted">
          No server offers its local network. This server's own LAN is under{" "}
          <button type="button" class="dk-link" onClick={() => openPage("/network/vpn/lan")}>Local network</button>.
        </p>
      )}
      <p class="dk-muted">The next server takes over when one stops answering. A server's own traffic and services are not touched. An exit node can see where its devices connect, so use servers you trust.</p>
      {menu && <Menu at={menu} onClose={() => setMenu(null)} />}
    </>
  );
}

/** The devices that go out through this node, and what each does while it does not answer. */
function Using({ links, node, act }: { links: Links; node: string; act: Act }) {
  const devices = Object.keys(links.exits).filter((d) => links.exits[d] === node);
  if (!devices.length) return <p class="dk-muted">No device uses it. Choose it for a device under Devices.</p>;
  return (
    <>
      <p class="dk-muted">While it does not answer, these devices:</p>
      {devices.map((d) => (
        <label class="nt-inline" key={d}>
          <span class="nt-cut" title={d}>{d}</span>
          <select
            value={links.fallback.includes(d) ? "home" : "block"}
            disabled={act.busy}
            onChange={(e) => {
              const home = e.currentTarget.value === "home";
              void act.run(() => setFallback(d, node, home), () => fallbackNote(d, node, home));
            }}
          >
            <option value="block">Have no internet</option>
            <option value="home">Use this server's internet</option>
          </select>
        </label>
      ))}
    </>
  );
}
