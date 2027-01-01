// The first page: is the VPN all right, and what needs the person now. A new VPN gets its first steps here.
import { Check, CircleCheck, Globe, Info, Mail, Network, TriangleAlert, X } from "lucide-preact";
import type { ComponentChildren } from "preact";
import { day, type Device, type Links, names, type Person, rate, readSummary, type Summary, usePoll } from "./data";
import { openAddDevice, openExitNode, openShare } from "./device-windows";
import { exitNodes, openAddExit, openUse, useUnused, ways } from "./exits";
import { APPS, openInvite } from "./invite";
import { Notice, Waiting } from "./parts";
import { missed } from "./people";
import { openAddPerson } from "./people-windows";
import { linkTo } from "./route";

type Reload = () => Promise<unknown>;
type Known = { devices: Device[] | null; people: Person[] | null; links: Links | null; host: string; error: string; reload: Reload };

/** How many things wait for the person: for the number in the menu. */
export const waiting = (devices: Device[], people: Person[], links: Links | null) =>
  devices.filter((d) => d.share?.state === "asked").length + devices.filter((d) => d.share?.exit === "asked").length
  + (links ? exitNodes(links).filter((n) => n.lost || n.problem).length : 0) + people.filter(missed).length;

export function Overview({ devices, people, links, host, error, reload }: Known) {
  const { data: summary, error: unread } = usePoll(readSummary, 60);
  const fresh = !!devices && !!people && !devices.length;
  return (
    <>
      <header class="head"><h1 tabIndex={-1}>Overview</h1></header>
      <Health devices={devices} links={links} host={host} error={error} summary={summary} known={!!devices && (!!summary || !!unread)} reload={reload} />
      {fresh && <FirstSteps devices={devices} people={people} links={links} reload={reload} />}
      {devices && people && !(fresh && !waiting(devices, people, links)) && <Attention devices={devices} people={people} links={links} summary={summary} reload={reload} />}
    </>
  );
}

function Health({ devices, links, host, error, summary, known, reload }: Omit<Known, "people"> & { summary: Summary | null; known: boolean }) {
  const vpn = summary?.vpn.state;
  const bad = !!error || vpn?.tone === "bad";
  const unsure = !bad && vpn?.tone === "warn";
  const title = error ? "The server does not answer" : bad ? "The VPN is down" : unsure ? "The VPN needs a look" : known ? "The VPN is running" : "Looking at the VPN…";
  const text = error || (bad || unsure ? vpn!.detail : [host && `Devices connect to ${host}.`, !!summary?.vpn.up_since && `Running since ${day(summary.vpn.up_since)}.`].filter(Boolean).join(" "));
  const sum = (of: "rate_down" | "rate_up") => rate((devices ?? []).reduce((n, d) => n + (d.online ? d[of] : 0), 0));
  const nodes = links ? exitNodes(links) : [];
  const block = summary?.dns.service.installed ? summary.dns.blocking : null;
  return (
    <section class="card health" aria-label="State of the VPN">
      <div class={`health-top ${bad ? "bad" : unsure ? "warn" : known ? "good" : ""}`} role="status">
        {bad || unsure ? <TriangleAlert size={24} aria-hidden="true" /> : <CircleCheck size={24} aria-hidden="true" />}
        <div><h2>{title}</h2><p class="muted">{text || "\u00a0"}</p></div>
        {error && <button type="button" class="btn secondary" onClick={() => void reload()}>Try again</button>}
      </div>
      <dl class="figures">
        <Figure name="Devices online" href={linkTo("devices")}>{devices ? `${devices.filter((d) => d.online).length} of ${devices.length}` : "–"}</Figure>
        <Figure name="Traffic now">{devices ? <span class="rates">↓ {sum("rate_down")} <span>↑ {sum("rate_up")}</span></span> : "–"}</Figure>
        <Figure name="Exit nodes" href={linkTo("exits")}>{!links ? "–" : nodes.length ? `${nodes.filter((n) => !n.lost).length} of ${nodes.length} answer` : "None added"}</Figure>
        <Figure name="Ad blocking" href={linkTo("settings", "ads")}>{!summary ? "–" : !block ? "Not set up" : block.enabled ? `On, ${block.blocked_pct_today}% blocked` : "Off"}</Figure>
      </dl>
    </section>
  );
}

const Figure = ({ name, href, children }: { name: string; href?: string; children: ComponentChildren }) => (
  <div><dt>{name}</dt><dd>{href ? <a href={href}>{children}</a> : children}</dd></div>
);

function Attention({ devices, people, links, summary, reload }: { devices: Device[]; people: Person[]; links: Links | null; summary: Summary | null; reload: Reload }) {
  const unused = useUnused(links, devices);
  const size = { size: 18, "aria-hidden": "true" as const };
  const button = (text: string, label: string, run: () => void) => <button type="button" class="btn secondary" aria-label={label} onClick={run}>{text}</button>;
  const dns = summary?.dns.state;
  const list = [
    dns?.tone === "bad" && <Notice key="dns" tone="bad" icon={<TriangleAlert {...size} />} title="The DNS of the VPN does not work" act={<a class="btn secondary" href={linkTo("settings", "ads")}>Open</a>}>{dns.detail} Names and websites may not open on devices.</Notice>,
    ...(links ? exitNodes(links) : []).filter((n) => n.lost || n.problem).map((n) => {
      const who = ways(links!, devices, n.name).here;
      const cut = who.filter((d) => !links!.home.includes(d.name) && !links!.dns[d.name]?.direct).map((d) => d.display);
      return (
        <Notice key={`lost ${n.name}`} tone={n.lost && cut.length ? "bad" : "warn"} icon={<TriangleAlert {...size} />} title={n.lost ? `Exit node ${n.name} does not answer` : `Exit node ${n.name} needs a look`} act={<a class="btn secondary" href={linkTo("exits")} aria-label={`Open the exit nodes, for ${n.name}`}>Open</a>}>
          {[n.problem && `${n.problem.replace(/\.$/, "")}.`, n.lost ? (cut.length ? `No internet now on ${names(cut, 4)}.` : who.length ? `Used by ${names(who.map((d) => d.display), 4)}.` : "No device uses it.") : ""].filter(Boolean).join(" ")}
        </Notice>
      );
    }),
    ...devices.filter((d) => d.share?.state === "asked").map((d) => (
      <Notice key={`net ${d.name}`} tone="accent" icon={<Network {...size} />} title={`${d.display} wants to share its network`} act={button("Answer", `Answer about the network of ${d.display}`, () => openShare(d, reload))}>Other devices could then reach {d.share!.net}.</Notice>
    )),
    ...devices.filter((d) => d.share?.exit === "asked").map((d) => (
      <Notice key={`exit ${d.name}`} tone="accent" icon={<Globe {...size} />} title={`${d.display} offers to be an exit node`} act={button("Answer", `Answer about ${d.display} as an exit node`, () => openExitNode(d, reload))}>Other devices could then use its internet connection.</Notice>
    )),
    ...people.filter(missed).map((p) => (
      <Notice key={`late ${p.name}`} tone="warn" icon={<Mail {...size} />} title={`The invitation of ${p.name} expired`} act={button("Invite again", `Invite ${p.name} again`, () => openInvite({ name: p.name, display: p.name, person: true, email: p.email }))}>It was not used in time.</Notice>
    )),
    unused && (
      <Notice key="unused" icon={<Info {...size} />} title={`No device uses ${unused.n.name} yet`} act={<>
        {button("Choose devices", `Choose devices for ${unused.n.name}`, () => openUse(unused.n.name, unused.n.name, unused.away, reload, true))}
        <button type="button" class="icon" aria-label="Hide this" title="Hide this" onClick={unused.hide}><X size={16} aria-hidden="true" /></button>
      </>}>The exit node is ready. Choose which devices go out through it.</Notice>
    ),
  ].filter(Boolean);
  return (
    <section class="part" aria-labelledby="attention">
      <h2 id="attention">Needs your attention</h2>
      <div class="card">{!links ? <Waiting rows={1} /> : list.length ? list : <p class="calm"><Check size={18} aria-hidden="true" />Nothing right now.</p>}</div>
    </section>
  );
}

/** What to do with a new VPN, until the first device is there. */
function FirstSteps({ devices, people, links, reload }: { devices: Device[]; people: Person[]; links: Links | null; reload: Reload }) {
  const steps = [
    { done: !!people.length, title: "Invite the first person", text: "Begin with yourself. Everybody who uses this VPN gets a name and an invitation.", act: <button type="button" class="btn" onClick={() => openAddPerson(reload)}>Invite person</button> },
    { done: !!devices.length, title: "Connect a device", text: "Install the OpsDesk app on it and scan the code of the invitation. An iPhone, a Mac or a router uses the WireGuard app.", act: <><a class="btn secondary" href={APPS} target="_blank" rel="noreferrer">Get the app</a><button type="button" class="btn secondary" onClick={() => openAddDevice(people, reload)}>Add device</button></> },
    { done: !!links && !!exitNodes(links).length, title: "Add an exit node, if you want", text: "Then websites, and the company you rent this server from, do not see where your devices go.", act: <button type="button" class="btn secondary" onClick={() => openAddExit(reload)}>Add exit node</button> },
  ];
  return (
    <section class="part" aria-labelledby="first">
      <h2 id="first">First steps</h2>
      <ol class="card steps">
        {steps.map((s, i) => (
          <li key={s.title} class={s.done ? "done" : ""}>
            <span class="step" aria-hidden="true">{s.done ? <Check size={16} /> : i + 1}</span>
            <div><strong>{s.title}{s.done && <span class="unseen"> (done)</span>}</strong><small>{s.text}</small></div>
            {!s.done && <span class="notice-acts">{s.act}</span>}
          </li>
        ))}
      </ol>
    </section>
  );
}
