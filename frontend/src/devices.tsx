// The devices: one line for each, and the details of one beside them.
import { ArrowDown, ArrowUp, Globe, Laptop, MonitorSmartphone, Network, Pencil, Plus, Router, Search, Server, Smartphone, Tablet, TriangleAlert, Tv } from "lucide-preact";
import type { ComponentChildren } from "preact";
import { useEffect, useState } from "preact/hooks";
import { Said, Switch, useAct } from "./act";
import { call, read } from "./api";
import { count, type Device, ends, type Links, type Person, rate, seen, spell } from "./data";
import { openAddDevice, openEdit, openExitNode, openQr, openRemove, openSetup, openShare, openTurnOff } from "./device-windows";
import { Menu } from "./menu";
import { Window } from "./modal";
import { Badge, Copy, Empty, Fact, Group, Notice, quick, Waiting } from "./parts";
import { openReach, ReachFact } from "./reach";
import { closeItem, linkTo, type Route } from "./route";

type Reload = () => Promise<unknown>;
const ICONS: Record<string, typeof Laptop> = { phone: Smartphone, tablet: Tablet, laptop: Laptop, desktop: Laptop, server: Server, router: Router, tv: Tv };

/** What it is, and a dot for whether it is there. */
export function Face({ d, big }: { d: { type: string; state: Device["state"] }; big?: boolean }) {
  const Icon = ICONS[d.type] ?? MonitorSmartphone;
  return <span class={`face ${d.state}${big ? " big" : ""}`}><Icon size={big ? 22 : 18} aria-hidden="true" /><i /></span>;
}

/** Where the internet traffic of a device leaves, in words. */
function exitOf(d: Device, links: Links | null): { text: string; bad?: boolean; why?: string } {
  if (!links) return { text: "…" };
  if (links.nodes.some((n) => n.exit && n.name === d.name)) return { text: "–", why: "It is an exit node itself" };
  const at = links.exits[d.name] ?? "";
  if (at) {
    const node = links.nodes.find((n) => n.name === at);
    const lost = (!node || node.lost > 0) && !links.dns[d.name]?.direct;
    return lost ? { text: at, bad: true, why: node ? "Not answering" : "Removed" } : { text: at };
  }
  const full = links.devices.find((x) => x.name === d.name)?.full !== false;
  return full ? { text: "This server" } : { text: "Not used", why: "Its internet traffic does not go through the VPN" };
}

/** What is different about it, the most urgent first: a phone only has room for one. In its details the questions stand below, so there they are no badge. */
function Badges({ d, links, asks = d.share?.state === "asked" || d.share?.exit === "asked" }: { d: Device; links: Links | null; asks?: boolean }) {
  const node = links?.nodes.find((n) => n.name === d.name);
  return (
    <>
      {asks && <Badge tone="warn">Needs an answer</Badge>}
      {ends(d) && <Badge tone="warn">{ends(d)}</Badge>}
      {d.this_device && <Badge tone="accent">This device</Badge>}
      {(node?.exit || d.share?.exit === "on") && <Badge>Exit node</Badge>}
      {d.share?.state === "on" && <Badge title={d.share.net}>Shares a network</Badge>}
    </>
  );
}

type Sort = { by: "name" | "ip" | "exit" | "seen"; down: boolean };
const byNumber = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

export function Devices({ devices, people, links, reload, at }: { devices: Device[] | null; people: Person[] | null; links: Links | null; reload: Reload; at: Route }) {
  const [find, setFind] = useState("");
  const [sort, setSort] = useState<Sort>({ by: "name", down: false });
  const only = new URLSearchParams(at.query).get("person"); // null: everybody; "": those without an owner
  const words = find.trim().toLowerCase();
  const all = devices ?? [];
  const shown = all.filter((d) => (only === null || d.person === only) && (!words || [d.display, d.ip, d.host, d.person].some((w) => w.toLowerCase().includes(words))));
  const value = (d: Device) => (sort.by === "name" ? d.display : sort.by === "ip" ? d.ip : sort.by === "exit" ? exitOf(d, links).text : d.online ? "0" : d.last_seen ? String(1e11 - d.last_seen) : "9e99");
  shown.sort((a, b) => (sort.down ? -1 : 1) * byNumber.compare(value(a), value(b)) || byNumber.compare(a.display, b.display));
  const head = (by: Sort["by"], name: string) => (
    <th scope="col" aria-sort={sort.by === by ? (sort.down ? "descending" : "ascending") : undefined}>
      <button type="button" onClick={() => setSort({ by, down: sort.by === by && !sort.down })}>{name}{sort.by === by && (sort.down ? <ArrowDown size={14} aria-hidden="true" /> : <ArrowUp size={14} aria-hidden="true" />)}</button>
    </th>
  );
  const owners = [...new Set([...(people ?? []).map((p) => p.name), ...all.map((d) => d.person).filter(Boolean)])];
  const choose = (v: string) => location.replace(linkTo("devices", "", v === "*" ? "" : new URLSearchParams({ person: v }).toString()));
  const open = at.item ? all.find((d) => d.name === at.item) : undefined;
  useEffect(() => {
    if (devices && at.item && !open) closeItem(at); // it was removed, or the link is an old one
  }, [!!devices, at.item, !open]);
  return (
    <>
      <header class="head">
        <h1 tabIndex={-1}>Devices</h1>
        {!!all.length && <p class="muted">{count(all.length, "device")}, {all.filter((d) => d.online).length} online</p>}
        <button type="button" class="btn" onClick={() => openAddDevice(people ?? [], reload)}><Plus size={16} aria-hidden="true" />Add device</button>
      </header>
      {!!all.length && (
        <div class="tools">
          <label class="search"><Search size={16} aria-hidden="true" /><input type="search" placeholder="Search devices" aria-label="Search the devices" value={find} onInput={(e) => setFind(e.currentTarget.value)} /></label>
          <select aria-label="Show the devices of" value={only ?? "*"} onChange={(e) => choose(e.currentTarget.value)}>
            <option value="*">All people</option>
            {owners.map((p) => <option key={p} value={p}>{p}</option>)}
            {(only === "" || all.some((d) => !d.person)) && <option value="">No owner</option>}
          </select>
        </div>
      )}
      <div class="card">
        {!devices ? <Waiting rows={6} /> : !all.length ? (
          <Empty icon={<MonitorSmartphone size={28} aria-hidden="true" />} title="No devices yet">
            <p>A device appears here when somebody connects with the OpsDesk app, or when you add one.</p>
          </Empty>
        ) : !shown.length ? (
          <Empty icon={<Search size={28} aria-hidden="true" />} title="No device matches">
            <button type="button" class="btn secondary" onClick={() => (setFind(""), only !== null && choose("*"))}>Show all devices</button>
          </Empty>
        ) : (
          <table class="table devices">
            <thead><tr>{head("name", "Device")}{head("ip", "Address")}{head("exit", "Exit node")}{head("seen", "Last seen")}<th class="menu-col"><span class="unseen">Actions</span></th></tr></thead>
            <tbody>{shown.map((d) => <DeviceRow key={d.name} d={d} links={links} reload={reload} query={at.query} />)}</tbody>
          </table>
        )}
      </div>
      {open && <Panel d={open} links={links} people={people ?? []} reload={reload} finish={() => closeItem(at)} />}
    </>
  );
}

/** A click anywhere on a row opens it, except on what does something itself, or while text is being selected. */
export const rowClick = (to: string) => (e: MouseEvent) => {
  if ((e.target as Element).closest("a, button, input, select, [popover]") || getSelection()?.toString()) return;
  location.hash = to;
};

function turnOn(d: Device, reload: Reload) {
  if (d.expiry.state === "expired") return openEdit(d, reload);
  void quick(() => call("clients.enable", { name: d.name }), `${d.display} is on.`, reload);
}

function DeviceRow({ d, links, reload, query }: { d: Device; links: Links | null; reload: Reload; query: string }) {
  const exit = exitOf(d, links);
  const to = linkTo("devices", d.name, query);
  return (
    <tr class={d.enabled ? "" : "off"} onClick={rowClick(to)}>
      <td>
        <div class="cell">
          <Face d={d} />
          <div class="who">
            <span class="name"><a href={to} title={d.display}>{d.display}</a><Badges d={d} links={links} /></span>
            <small class="only-wide">{d.person || "No owner"}</small>
            <small class="only-narrow"><span class={d.online ? "ok" : ""}>{seen(d)}</span> · {d.person || "No owner"} · {d.ip}</small>
          </div>
        </div>
      </td>
      <td class="only-wide"><div class="stack"><Copy text={d.ip} what="the address" />{d.host && <Copy text={d.host} what="the name" />}</div></td>
      <td class="only-wide"><div class="stack" title={exit.why}><span class="cut">{exit.text}</span>{exit.bad && <small class="bad">{exit.why}</small>}</div></td>
      <td class="only-wide"><span class={d.online ? "ok" : "muted"}>{seen(d)}</span></td>
      <td class="menu-col">
        <Menu label={`Actions for ${d.display}`} items={[
          { text: "Details", run: () => void (location.hash = to) },
          { text: "Name and end of access", run: () => openEdit(d, reload) },
          { text: "What it may reach", run: () => openReach({ device: d }, reload) },
          { text: "Set up again", run: () => openSetup(d) },
          d.enabled ? { text: "Turn off", run: () => openTurnOff(d, reload) } : { text: "Turn on", run: () => turnOn(d, reload) },
          { text: "Remove", danger: true, run: () => openRemove(d, reload) },
        ]} />
      </td>
    </tr>
  );
}

// ---- the details of one

type Lan = { lan_access: boolean | null; lan_global: boolean };

function Panel({ d, links, people, reload, finish }: { d: Device; links: Links | null; people: Person[]; reload: Reload; finish: () => void }) {
  const act = useAct(reload);
  const node = links?.nodes.find((n) => n.name === d.name);
  const [lan, setLan] = useState<Lan | null>(null);
  useEffect(() => {
    read<Lan>("clients.sheet_live", { name: d.name }).then(setLan, () => {}); // only one line of this window
  }, []);
  const share = d.share;
  const away = node?.alive ? "" : " It is not connected now.";
  const button = (text: string, run: () => void, label?: string) => <button type="button" class="btn secondary small" aria-label={label} onClick={run}>{text}</button>;
  return (
    <Window title={`Details of ${d.display}`} look="side" finish={finish} head={
      <div class="cell">
        <Face d={d} big />
        <div class="who">
          <span class="name"><h2 tabIndex={-1} autofocus>{d.display}</h2><button type="button" class="icon small" aria-label="Change the name" title="Change the name" onClick={() => openEdit(d, reload)}><Pencil size={15} aria-hidden="true" /></button></span>
          <small class={d.online ? "ok" : ""}>{d.online ? (d.online_since ? `Online for ${spell(Date.now() / 1000 - d.online_since)}` : "Online") : d.state === "offline" ? `Last seen ${seen(d)}` : seen(d)}</small>
        </div>
      </div>
    }>
      <div class="badges"><Badges d={d} links={links} asks={false} /></div>
      <Said act={act} />
      {(share?.state === "asked" || share?.exit === "asked") && <div class="asks">
        {share.state === "asked" && <Notice tone="accent" icon={<Network size={18} aria-hidden="true" />} title="Wants to share its network" act={button("Answer", () => openShare(d, reload), "Answer about the network")}>{share.net}</Notice>}
        {share.exit === "asked" && <Notice tone="accent" icon={<Globe size={18} aria-hidden="true" />} title="Offers to be an exit node" act={button("Answer", () => openExitNode(d, reload), "Answer about the exit node")}>Other devices could then use its internet connection.</Notice>}
      </div>}

      <Group title="Connection">
        <Fact name="Address"><Copy text={d.ip} what="the address" /></Fact>
        <Fact name="Name">{d.host ? <Copy text={d.host} what="the name" /> : <a href={linkTo("settings", "names")}>Choose what the names end in</a>}</Fact>
        {d.from_display && <Fact name={d.online ? "Connects from" : "Last connected from"}>{d.from_display}</Fact>}
        <Fact name="Traffic" note="Only what goes through this server">
          {d.online && <span class="rates">↓ {rate(d.rate_down)}  ↑ {rate(d.rate_up)}</span>}
          <span>{d.today_h} today, {d.month_h} this month</span>
        </Fact>
      </Group>

      <ExitChoice d={d} links={links} reload={reload} />

      <Group title="Access">
        <Fact name="Owner" act={!d.by_app && button("Change", () => openReach({ device: d }, reload), "Change the owner")}>{d.person ? <a href={linkTo("people", d.person)}>{d.person}</a> : "Nobody"}</Fact>
        <ReachFact of={{ device: d }} people={people} reload={reload} />
        <Fact name="Access ends" act={button("Change", () => openEdit(d, reload), "Change when the access ends")}>{ends(d).replace(/^Ends /, "") || "Never"}</Fact>
        {lan?.lan_global && lan.lan_access !== null && (
          <Fact name="Server's network" act={
            <Switch on={!!lan.lan_access} label="May reach the server's network" busy={act.busy} onChange={async (enabled) => {
              const r = await act.run(() => call<{ lan_access: boolean }>("clients.set_lan_access", { name: d.name, enabled }), () => "Saved. Load the new settings on the device once: Set up again.");
              if (r) setLan({ ...lan, lan_access: r.lan_access });
            }} />
          }>{lan.lan_access ? "May reach it" : "May not reach it"}</Fact>
        )}
      </Group>

      {(!!share?.net || !!share?.exit) && (
        <Group title="Sharing">
          {!!share.net && (
            <Fact name="Network" act={button(share.state === "on" ? "Change" : "Answer", () => openShare(d, reload), `${share.state === "on" ? "Change" : "Answer"}: the network it shares`)} note={share.state === "on" ? `Shared with ${share.all ? "everybody" : d.person ? `the devices of ${d.person}` : "devices without an owner"}.${away}` : share.state === "asked" ? "Needs an answer" : "Not shared: you did not allow it"}>{share.net}</Fact>
          )}
          {!!share.exit && (
            <Fact name="Exit node" act={button(share.exit === "on" ? "Change" : "Answer", () => openExitNode(d, reload), `${share.exit === "on" ? "Change" : "Answer"}: whether it is an exit node`)} note={share.exit === "on" ? `Other devices can send their internet traffic out here.${away}` : share.exit === "asked" ? "Needs an answer" : "You did not allow it"}>{share.exit === "on" ? "On" : "Off"}</Fact>
          )}
        </Group>
      )}

      <Group title="Device">
        <Fact name="May connect" note={d.enabled ? "" : "The server refuses it until you turn it on."} act={<Switch on={d.enabled} label={d.enabled ? `Turn off ${d.display}` : `Turn on ${d.display}`} busy={act.busy} onChange={(on) => (on && d.expiry.state !== "expired" ? void act.run(() => call("clients.enable", { name: d.name }), () => "") : on ? openEdit(d, reload) : openTurnOff(d, reload))} />}>{d.enabled ? "Yes" : "No, it is turned off"}</Fact>
        <Fact name="Setup" act={button("Set up again", () => openSetup(d))}>Code, file or link</Fact>
      </Group>
      <div class="btn-row"><button type="button" class="btn danger-quiet" onClick={() => openRemove(d, reload)}>Remove this device</button></div>
    </Window>
  );
}

/** Where the internet traffic of a device leaves, and choosing another place. */
function ExitChoice({ d, links, reload }: { d: Device; links: Links | null; reload: Reload }) {
  const act = useAct(reload);
  if (!links) return <Group title="Exit node"><Waiting rows={1} /></Group>;
  const at = links.exits[d.name] ?? "";
  const nodes = links.nodes.filter((n) => n.exit);
  const lost = nodes.find((n) => n.name === at)?.lost;
  const dns = links.dns[d.name];
  const mine = links.devices.find((x) => x.name === d.name);
  const wrap = (children: ComponentChildren) => <Group title="Exit node">{children}</Group>;
  if (nodes.some((n) => n.name === d.name)) return wrap(<p class="muted">It is an exit node itself, so it can not use another one.</p>);
  if (!mine) return null;
  async function choose(to: string) {
    const r = await act.run(
      () => call<{ new_config: boolean; by_itself: boolean }>("links.set_exit", { device: d.name, node: to }),
      (r) => !to
        ? "Saved. Its internet traffic now leaves from this server."
        : r.by_itself
          ? `Saved. Its app connects to ${to} within a minute. Until then it has no internet.`
          : `Saved. Its internet traffic now leaves from ${to}.`,
    );
    if (r?.new_config) openQr(d, "Until now only the traffic between your devices went through the VPN on this device. Load its new settings on it once: scan this code or open the file.");
  }
  return wrap(
    <>
      <select value={at} disabled={act.busy} aria-label={`Exit node of ${d.display}`} onChange={(e) => void choose(e.currentTarget.value)}>
        <option value="">{mine.full || at ? "This server" : "Not used"}</option>
        {at && !nodes.some((n) => n.name === at) && <option value={at}>{at} (removed)</option>}
        {nodes.map((n) => <option key={n.name} value={n.name}>{n.name}{n.lost && n.name !== at ? " (not answering)" : ""}</option>)}
      </select>
      <Said act={act} />
      {at && !!lost && !dns?.direct && (
        <p class="warn"><TriangleAlert size={16} aria-hidden="true" /> {at} does not answer, {links.home.includes(d.name) ? "so its internet traffic leaves from this server meanwhile." : "so this device has no internet now."}</p>
      )}
      {at && !lost && dns && !dns.ok && <p class="warn">{dns.text}.</p>}
      <p class="muted">{at
        ? dns?.direct
          ? `Its app connects to ${at} by itself. This server sees none of its internet traffic.`
          : `Its traffic goes to ${at} by way of this server, which can see the sites it visits.${nodes.find((n) => n.name === at)?.provider === "pia" ? " With the OpsDesk app on it, it would connect there by itself." : ""}`
        : mine.full
          ? "Its internet traffic leaves from this server. The server, and the company you rent it from, can see the sites it visits."
          : "Only the traffic between your devices goes through the VPN. Its internet stays as it is."}</p>
    </>,
  );
}
