// The console: a pane on the left, and one page beside it. The overview has it all; the others have one part each.
import { Globe, LayoutGrid, LogOut, Menu as Lines, Network, Plus, Settings as Gear, Users } from "lucide-preact";
import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { type Session, signOut } from "./api";
import { type Device, type Links, rate, readDevices, readHost, readLinks, readPeople, usePoll } from "./data";
import { openAdd, openExitNode, openShare } from "./devices";
import { Exits, exitNodes, Unused } from "./exits";
import { Menu } from "./menu";
import { openAddPerson, People } from "./people";
import { Settings } from "./settings";

const PAGES = { overview: "Overview", people: "People & Devices", exits: "Exit Nodes", settings: "Settings" };
type Where = keyof typeof PAGES;
const where = () => (location.hash.slice(1) in PAGES ? location.hash.slice(1) : "overview") as Where;
const count = (n: number, one: string, more = `${one}s`) => `${n} ${n === 1 ? one : more}`;

export function Page({ me, onReach }: { me: Session; onReach: (error: string) => void }) {
  const devices = usePoll(readDevices, 4);
  const links = usePoll(readLinks, 15);
  const people = usePoll(readPeople, 15);
  const host = usePoll(readHost, 300).data ?? "";
  const reload = () => Promise.all([devices.again(), links.again(), people.again()]);
  useEffect(() => onReach(devices.error && links.error ? devices.error : ""), [devices.error, links.error]);

  const [at, setAt] = useState(where);
  const [open, setOpen] = useState(false); // the pane: on a phone it lies over the page, on a PC it shows words beside the icons
  const [slim, setSlim] = useState(false);
  const title = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    const go = () => {
      setAt(where());
      setOpen(false);
      scrollTo(0, 0);
      title.current?.focus({ preventScroll: true });
    };
    addEventListener("hashchange", go);
    return () => removeEventListener("hashchange", go);
  }, []);
  useEffect(() => {
    document.title = `${PAGES[at]} · OpsDesk VPN`;
  }, [at]);

  const list = devices.data ?? [];
  const online = !devices.error;
  const go = (to: Where, Icon: typeof Globe, n?: number) => (
    <a href={`#${to}`} title={PAGES[to]} aria-current={at === to ? "page" : undefined}>
      <Icon size={18} aria-hidden="true" /><span>{PAGES[to]}</span>{!!n && <b>{n}</b>}
    </a>
  );
  const lines = <button type="button" class="icon" aria-label="Menu" aria-expanded={open || !slim} onClick={() => (matchMedia("(max-width: 900px)").matches ? setOpen(!open) : setSlim(!slim))}><Lines size={18} aria-hidden="true" /></button>;
  const shared = { people: people.data, devices: list, links: links.data, reload };
  const both = at === "overview";
  return (
    <div class={`shell${slim ? " slim" : ""}${open ? " open" : ""}`}>
      <div class="bar">{lines}<strong>OpsDesk VPN</strong></div>
      {open && <button type="button" class="shade" aria-label="Close the menu" onClick={() => setOpen(false)} />}
      <nav class="pane" aria-label="OpsDesk VPN">
        <div class="brand">
          {lines}
          <Mark />
          <span><strong>OpsDesk VPN</strong><small><i class={online ? "dot good" : "dot bad"} />{host || "Your server"}</small></span>
        </div>
        {go("overview", LayoutGrid)}
        {go("people", Users, people.data?.length)}
        {go("exits", Globe, links.data ? exitNodes(links.data).length + 1 : 0)}
        <hr />
        {go("settings", Gear)}
        {me.user && me.user !== "internal" && <button type="button" title="Sign out" onClick={() => void signOut()}><LogOut size={18} aria-hidden="true" /><span>Sign out</span></button>}
      </nav>
      <main class="content">
        <header class="head">
          <div>
            <h1 ref={title} tabIndex={-1}>{PAGES[at]}</h1>
            {both && <p class="muted">Your people, their devices, and where their internet goes out</p>}
          </div>
          {(both || at === "people") && (
            <>
              {/* One way for everybody: a person, whose devices come by themselves. The other one is for what our app does not run on. */}
              <button type="button" class="btn" onClick={() => openAddPerson(reload)}><Plus size={16} aria-hidden="true" />Add person</button>
              <Menu label="Other ways to add something" items={[{ text: "iPhone, router or other device without our app", run: () => openAdd(reload) }]} />
            </>
          )}
        </header>
        {[devices.error, links.error, people.error].filter((e, i, all) => e && all.indexOf(e) === i).map((e) => <p class="error" role="alert" key={e}>{e}</p>)}
        {both && <Stats host={host} online={online} devices={list} people={people.data?.length ?? 0} links={links.data} />}
        {both && links.data && <Unused links={links.data} devices={list} reload={reload} />}
        {at !== "settings" && list.filter((d) => d.share?.state === "asked").map((d) => (
          <div class="info" role="status" key={d.name}>
            <Network size={18} aria-hidden="true" />
            <p><strong>{d.display}</strong> wants to share the network it is on, {d.share!.net}, with other devices.</p>
            <button type="button" class="btn" onClick={() => openShare(d, reload)}>Answer</button>
          </div>
        ))}
        {at !== "settings" && list.filter((d) => d.share?.exit === "asked").map((d) => (
          <div class="info" role="status" key={`${d.name} exit`}>
            <Globe size={18} aria-hidden="true" />
            <p><strong>{d.display}</strong> offers to be an exit node: the internet of other devices could leave from it.</p>
            <button type="button" class="btn" onClick={() => openExitNode(d, reload)}>Answer</button>
          </div>
        ))}
        {at === "settings" ? <Settings /> : (
          <div class={both ? "columns" : "columns one"}>
            {at !== "exits" && <People {...shared} loading={!devices.data && !devices.error} />}
            {at !== "people" && <Exits links={links.data} devices={list} host={host} reload={reload} />}
          </div>
        )}
      </main>
    </div>
  );
}

function Stat({ name, children, more }: { name: string; children: ComponentChildren; more: string }) {
  return <li class="card pad"><small>{name}</small><strong>{children}</strong><small class="text">{more}</small></li>;
}

function Stats({ host, online, devices, people, links }: { host: string; online: boolean; devices: Device[]; people: number; links: Links | null }) {
  const sum = (of: "rate_down" | "rate_up") => rate(devices.reduce((n, d) => n + (d.online ? d[of] : 0), 0));
  const nodes = links ? exitNodes(links) : [];
  const away = devices.filter((d) => links?.exits[d.name]).length;
  return (
    <ul class="stats">
      <Stat name="VPN Server" more={host}><i class={online ? "dot good" : "dot bad"} />{online ? "Online" : "Not answering"}</Stat>
      <Stat name="Active Devices" more={`Across ${count(people, "person", "people")}`}>{devices.filter((d) => d.online).length} of {devices.length} online</Stat>
      <Stat name="Live Throughput" more="Through this server now"><span class="rates">↓ {sum("rate_down")} ↑ {sum("rate_up")}</span></Stat>
      <Stat name="Exit Routing" more={`${count(nodes.filter((n) => !n.lost).length + 1, "exit node")} ready`}>{devices.length - away} direct · {away} through an exit</Stat>
    </ul>
  );
}

function Mark() {
  return (
    <svg class="mark" viewBox="0 0 24 24" aria-hidden="true">
      <path d="M12 2 4 5v6c0 5.2 3.4 9.4 8 11 4.6-1.6 8-5.8 8-11V5z" />
      <path d="m8.5 12 2.5 2.5 4.5-5" />
    </svg>
  );
}
