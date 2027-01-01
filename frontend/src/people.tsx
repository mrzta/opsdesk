// The people who may connect with the apps: one line for each, and the details of one beside them.
import { Search, TriangleAlert, UserPlus, Users } from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import { Said, Switch, useAct } from "./act";
import { call } from "./api";
import { ago, count, type Device, moment, type Person, seen } from "./data";
import { Face, rowClick } from "./devices";
import { openInvite } from "./invite";
import { Menu } from "./menu";
import { Window } from "./modal";
import { Badge, Empty, Fact, Group, Notice, quick, type Tone, Waiting } from "./parts";
import { openAddPerson, openAnother, openNewPassword, openRemovePerson, openTurnOffPerson } from "./people-windows";
import { openReach, ReachFact, reachShort } from "./reach";
import { closeItem, linkTo, type Route } from "./route";

type Reload = () => Promise<unknown>;
const MANY = 8; // from here on there is a box to search in

/** An invitation that nobody used in time. */
export const missed = (p: Person) => p.on && !p.devices.length && p.invite?.state === "expired";
const openInvitation = (p: Person) => openInvite({ name: p.name, display: p.name, person: true, email: p.email });
const online = (p: Person) => p.devices.filter((d) => d.state === "online").length;
const devicesOf = (p: Person) => linkTo("devices", "", new URLSearchParams({ person: p.name }).toString());

function invitation(p: Person): { text: string; tone: Tone } {
  const i = p.invite;
  if (!p.on) return { text: "–", tone: "" };
  if (i?.state === "active") return { text: `Sent, works until ${moment(i.expires)}`, tone: "accent" };
  if (p.devices.length || i?.state === "used") return { text: "Accepted", tone: "" };
  return i ? { text: "Expired", tone: "warn" } : { text: "Not invited yet", tone: "" };
}

const Avatar = ({ p, big }: { p: Person; big?: boolean }) => <span class={`face round${online(p) ? " online" : ""}${big ? " big" : ""}`} aria-hidden="true">{p.name.slice(0, 2).toUpperCase()}<i /></span>;

export function People({ people, devices, reload, at }: { people: Person[] | null; devices: Device[]; reload: Reload; at: Route }) {
  const [find, setFind] = useState("");
  const words = find.trim().toLowerCase();
  const all = people ?? [];
  const shown = all.filter((p) => !words || [p.name, p.email].some((w) => w.toLowerCase().includes(words)));
  const open = at.item ? all.find((p) => p.name === at.item) : undefined;
  useEffect(() => {
    if (people && at.item && !open) closeItem(at);
  }, [!!people, at.item, !open]);
  const invite = <button type="button" class="btn" onClick={() => openAddPerson(reload)}><UserPlus size={16} aria-hidden="true" />Invite person</button>;
  return (
    <>
      <header class="head">
        <h1 tabIndex={-1}>People</h1>
        {!!all.length && <p class="muted">{count(all.length, "person", "people")}</p>}
        {!!all.length && invite}
      </header>
      {all.length > MANY && <div class="tools"><label class="search"><Search size={16} aria-hidden="true" /><input type="search" placeholder="Search people" aria-label="Search the people" value={find} onInput={(e) => setFind(e.currentTarget.value)} /></label></div>}
      <div class="card">
        {!people ? <Waiting /> : !all.length ? (
          <Empty icon={<Users size={28} aria-hidden="true" />} title="Nobody is invited yet">
            <p>Everybody who uses this VPN has a name here, you too. They get an invitation, install the OpsDesk app, and are connected.</p>
            {invite}
          </Empty>
        ) : !shown.length ? (
          <Empty icon={<Search size={28} aria-hidden="true" />} title="Nobody matches"><button type="button" class="btn secondary" onClick={() => setFind("")}>Show everybody</button></Empty>
        ) : (
          <table class="table people">
            <thead><tr><th scope="col">Person</th><th scope="col">Devices</th><th scope="col">Invitation</th><th class="menu-col"><span class="unseen">Actions</span></th></tr></thead>
            <tbody>{shown.map((p) => <PersonRow key={p.name} p={p} devices={devices} reload={reload} />)}</tbody>
          </table>
        )}
      </div>
      {open && <Panel p={open} people={all} devices={devices} reload={reload} finish={() => closeItem(at)} />}
    </>
  );
}

const turnOn = (p: Person, reload: Reload) => void quick(() => call("people.switch", { name: p.name, on: true }), `${p.name} is on.`, reload);
const turnOff = (p: Person, devices: Device[], reload: Reload) => openTurnOffPerson(p, devices.find((d) => d.this_device && d.person === p.name)?.display, reload);

function PersonRow({ p, devices, reload }: { p: Person; devices: Device[]; reload: Reload }) {
  const to = linkTo("people", p.name);
  const i = invitation(p);
  const has = p.devices.length ? count(p.devices.length, "device") : "No devices";
  return (
    <tr class={p.on ? "" : "off"} onClick={rowClick(to)}>
      <td>
        <div class="cell">
          <Avatar p={p} />
          <div class="who">
            <span class="name"><a href={to}>{p.name}</a>{!p.on && <Badge tone="warn">Turned off</Badge>}{p.reach.mode && <Badge>{reachShort(p.reach)}</Badge>}</span>
            <small class="only-wide">{p.email || "No email address"}</small>
            <small class="only-narrow">{has}{i.tone ? <> · <span class={i.tone}>{i.tone === "warn" ? "Invitation expired" : "Invited"}</span></> : !!online(p) && ` · ${online(p)} online`}</small>
          </div>
        </div>
      </td>
      <td class="only-wide"><div class="stack">{p.devices.length ? <a href={devicesOf(p)}>{has}</a> : <span class="muted">None</span>}{!!p.devices.length && <small>{online(p) ? `${online(p)} online` : "None online"}</small>}</div></td>
      <td class="only-wide"><span class={i.tone === "warn" ? "warn" : i.tone ? "" : "muted"}>{i.text}</span></td>
      <td class="menu-col">
        <Menu label={`Actions for ${p.name}`} items={[
          { text: "Details", run: () => void (location.hash = to) },
          p.on && { text: p.devices.length ? "Invite by mail or link" : "Invite again", run: () => openInvitation(p) },
          p.on && { text: "Add a device", run: () => openAnother(p) },
          { text: "What they may reach", run: () => openReach({ person: p }, reload) },
          { text: "New password", run: () => openNewPassword(p) },
          p.on ? { text: "Turn off", run: () => turnOff(p, devices, reload) } : { text: "Turn on", run: () => turnOn(p, reload) },
          { text: "Remove", danger: true, run: () => openRemovePerson(p, reload) },
        ]} />
      </td>
    </tr>
  );
}

function Panel({ p, people, devices, reload, finish }: { p: Person; people: Person[]; devices: Device[]; reload: Reload; finish: () => void }) {
  const act = useAct(reload);
  const i = invitation(p);
  const button = (text: string, run: () => void, label?: string) => <button type="button" class="btn secondary small" aria-label={label} onClick={run}>{text}</button>;
  return (
    <Window title={`Details of ${p.name}`} look="side" finish={finish} head={
      <div class="cell">
        <Avatar p={p} big />
        <div class="who"><span class="name"><h2 tabIndex={-1} autofocus>{p.name}</h2></span><small>{p.email || "No email address"}</small></div>
      </div>
    }>
      {(!p.on || !!p.reach.mode) && <div class="badges">{!p.on && <Badge tone="warn">Turned off</Badge>}{p.reach.mode && <Badge>{reachShort(p.reach)}</Badge>}</div>}
      <Said act={act} />
      {missed(p) && <div class="asks"><Notice tone="warn" icon={<TriangleAlert size={18} aria-hidden="true" />} title="The invitation expired" act={button("Invite again", () => openInvitation(p))}>It was not used in time.</Notice></div>}

      <Group title={p.devices.length ? `Devices (${p.devices.length})` : "Devices"}>
        {p.devices.length ? (
          <ul class="mini">
            {p.devices.map((x) => {
              const d = devices.find((y) => y.name === x.name);
              return <li key={x.name}><a href={linkTo("devices", x.name)}><Face d={{ type: d?.type ?? "other", state: x.state }} /><span class="cut">{x.display}</span><small class={x.state === "online" ? "ok" : ""}>{d ? seen(d) : x.state_text}</small></a></li>;
            })}
          </ul>
        ) : <p class="muted">None yet. A device appears here when {p.name} signs in with the app on it.</p>}
        {p.on && <div class="btn-row">{button("Add a device", () => openAnother(p))}</div>}
      </Group>

      <Group title="Access">
        <ReachFact of={{ person: p }} people={people} reload={reload} />
        {p.on && (
          <Fact name="Invitation" act={button("Invite", () => openInvitation(p), "Invite by mail or link")} note={p.invite?.state === "used" && `Used ${moment(p.invite.used)}${p.invite.used_from ? ` from ${p.invite.used_from}` : ""}. Was that somebody else? Remove ${p.name} and invite them again.`}>{i.text}</Fact>
        )}
        <Fact name="Password" act={button("New password", () => openNewPassword(p))} note={p.seen ? `Last sign-in ${ago(p.seen)}` : "Has not signed in yet"} />
        <Fact name="May connect" note={p.on ? "" : "The server refuses all their devices until you turn them on."} act={
          <Switch on={p.on} label={p.on ? `Turn off ${p.name}` : `Turn on ${p.name}`} busy={act.busy} onChange={(on) => (on ? void act.run(() => call("people.switch", { name: p.name, on }), () => "") : turnOff(p, devices, reload))} />
        }>{p.on ? "Yes" : "No, turned off"}</Fact>
      </Group>
      <div class="btn-row"><button type="button" class="btn danger-quiet" onClick={() => openRemovePerson(p, reload)}>Remove this person</button></div>
    </Window>
  );
}
