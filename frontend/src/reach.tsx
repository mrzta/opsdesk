// What a device, or all devices of a person, may reach besides the internet. Without a rule the switches under Settings, Access count.
import { useState } from "preact/hooks";
import { Said, useAct } from "./act";
import { call, read } from "./api";
import { type Device, names as and, type Person, readDevices, readPeople, type Rule, useRead } from "./data";
import { ask } from "./modal";
import { Fact, Waiting } from "./parts";

type Net = { lan: { available: boolean; lan_access: boolean; client_to_client: boolean } };
const readNet = () => read<{ network: Net }>("network.summary").then((r) => r.network.lan);

/** Which other devices it reaches, for the end of a sentence. `open`: the switch for all devices. */
export function reachText(rule: Rule, open: boolean, person: string, called: (name: string) => string = (x) => x): string {
  const own = person ? `the other devices of ${person}` : "";
  const home = rule.lan ? "the server's network" : "";
  switch (rule.mode) {
    case "all": return "every other device";
    case "none": return home || "no other device";
    case "own": return and([own || "no other device", home].filter(Boolean));
    case "some": return and([own, ...rule.people.map((p) => `the devices of ${p}`), ...rule.devices.map(called), home].filter(Boolean));
  }
  return open ? "every other device" : own || "no other device";
}

/** A rule in two or three words, for a list; "" when there is none. */
export const reachShort = (rule: Rule) => ({ "": "", none: "Internet only", own: "Own devices only", some: "Chosen devices only", all: "Reaches everything" })[rule.mode];

/** One line for a window that gives access away, with the way to change it. */
export function ReachLine({ name, person }: { name: string; person?: boolean }) {
  const { data, again } = useRead(() => Promise.all([readNet(), readDevices(), readPeople()]));
  if (!data) return null;
  const [net, devices, people] = data;
  const p = people.find((x) => x.name === name);
  const d = devices.find((x) => x.name === name);
  const of = person ? p && { person: p } : d && { device: d };
  if (!of) return null;
  const rule = of.person ? of.person.reach : of.device!.reach;
  const called = (n: string) => devices.find((x) => x.name === n)?.display ?? n;
  return (
    <div class="line">
      <span>
        <strong>{person ? "Their devices reach" : "It reaches"} {reachText(rule, net.client_to_client, person ? name : d!.person, called)}</strong>
        <small>{rule.mode ? "You chose this" : "As set for everybody in Settings, Access"}</small>
      </span>
      <button type="button" class="btn secondary" onClick={() => openReach(of, async () => again())}>Change</button>
    </div>
  );
}

/** The same as a line of the details of a device or a person. */
export function ReachFact({ of, people, reload }: { of: Of; people: Person[]; reload: () => Promise<unknown> }) {
  const { data: net } = useRead(readNet);
  const rule = of.device ? of.device.reach : of.person.reach;
  const person = of.device ? of.device.person : of.person.name;
  const all = people.flatMap((p) => p.devices);
  const text = reachText(rule, !!net?.client_to_client, person, (n) => all.find((x) => x.name === n)?.display ?? n);
  const from = of.device && of.device.reach.from === "person" ? `As set for ${person}` : rule.mode ? "You chose this" : "As set for everybody in Settings, Access";
  return (
    <Fact name="May reach" note={from} act={<button type="button" class="btn secondary small" aria-label="Change what it may reach" onClick={() => openReach(of, reload)}>Change</button>}>
      {rule.mode || net ? text[0].toUpperCase() + text.slice(1) : "…"}
    </Fact>
  );
}

type Of = { device: Device; person?: undefined } | { person: Person; device?: undefined };

function Reach({ device: d, person: p, reload, close }: Of & { reload: () => Promise<unknown>; close: () => void }) {
  const act = useAct(reload);
  const { data, error } = useRead(() => Promise.all([readNet(), readDevices(), readPeople()]));
  const first: Rule = d ? (d.reach.from === "device" ? d.reach : { mode: "", devices: [], people: [], lan: false }) : p!.reach;
  const [rule, setRule] = useState<Rule>({ mode: first.mode, devices: first.devices, people: first.people, lan: first.lan });
  const [whose, setWhose] = useState(d ? d.person : p!.name);
  if (error) return <p class="error" role="alert">{error}</p>;
  if (!data) return <Waiting rows={5} />;
  const [net, devices, people] = data;
  const it = d ? d.display : p!.name;
  const theirs = d ? "it" : "they";
  const now = people.find((x) => x.name === whose);
  const without = d && now?.reach.mode
    ? `As ${whose}: ${reachText(now.reach, net.client_to_client, whose, (n) => devices.find((x) => x.name === n)?.display ?? n)}`
    : `Now that is ${reachText({ mode: "", devices: [], people: [], lan: false }, net.client_to_client, whose)}`;
  const flip = (list: string[], name: string) => (list.includes(name) ? list.filter((x) => x !== name) : [...list, name]);
  const choice = (mode: Rule["mode"], title: string, text: string) => (
    <label><input type="radio" name="reach" checked={rule.mode === mode} onChange={() => setRule({ ...rule, mode })} /><span><strong>{title}</strong><small>{text}</small></span></label>
  );
  async function save(e: Event) {
    e.preventDefault();
    const done = await act.run(async () => {
      if (d && whose !== d.person) await call("clients.belongs", { name: d.name, person: whose });
      return call(d ? "clients.reach" : "people.reach", { name: d ? d.name : p!.name, mode: rule.mode === "own" && !whose ? "none" : rule.mode, devices: rule.devices, people: rule.people, lan: rule.lan });
    }, () => "");
    if (done) close();
  }
  return (
    <form class="form" onSubmit={(e) => void save(e)}>
      <Said act={act} />
      {d && (
        <label class="field">
          <span>Owner</span>
          <select value={whose} disabled={d.by_app} onChange={(e) => setWhose(e.currentTarget.value)}>
            <option value="">Nobody, like for a guest</option>
            {people.filter((x) => x.on || x.name === d.person).map((x) => <option key={x.name} value={x.name}>{x.name}</option>)}
          </select>
          {d.by_app && <small>{d.person} signed in with the app on it, so it stays theirs.</small>}
        </label>
      )}
      <fieldset class="choices">
        <legend>What may {theirs} reach besides the internet and the exit nodes?</legend>
        {choice("", d && now?.reach.mode ? `As set for ${whose}` : "As set for everybody in Settings", `${without}.`)}
        {choice("none", "No other device", `${it} does not learn their names either.`)}
        {!!whose && choice("own", `Only the devices of ${whose}`, "No device of anybody else.")}
        {choice("some", "Devices you choose", whose ? `The devices of ${whose}, and these.` : "Only these.")}
        {rule.mode === "some" && (
          <div class="picks">
            {people.filter((x) => x.name !== whose).map((x) => (
              <label key={`p-${x.name}`}><input type="checkbox" checked={rule.people.includes(x.name)} onChange={() => setRule({ ...rule, people: flip(rule.people, x.name) })} /><span>All devices of {x.name}</span></label>
            ))}
            {devices.filter((x) => x.name !== d?.name && (!whose || x.person !== whose)).map((x) => (
              <label key={`d-${x.name}`}><input type="checkbox" checked={rule.devices.includes(x.name)} onChange={() => setRule({ ...rule, devices: flip(rule.devices, x.name) })} /><span>{x.display}{x.person && !x.display.includes(x.person) ? ` (${x.person})` : ""}</span></label>
            ))}
          </div>
        )}
        {choice("all", "Every device", net.lan_access ? "And the server's network." : "Also those of other people.")}
      </fieldset>
      {net.lan_access && rule.mode && rule.mode !== "all" && (
        <label class="tick"><input type="checkbox" checked={rule.lan} onChange={() => setRule({ ...rule, lan: !rule.lan })} /><span>Also the server's network</span></label>
      )}
      <p class="muted">This works one way: what {theirs} may reach can answer, but gets no access to {d ? "it" : "them"} with this.</p>
      <div class="btn-row">
        <button class="btn" disabled={act.busy || (rule.mode === "some" && !rule.devices.length && !rule.people.length)}>{act.busy ? "Saving…" : "Save"}</button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export const openReach = (of: Of, reload: () => Promise<unknown>) =>
  void ask<void>(`What ${of.device ? of.device.display : of.person.name} may reach`, (close) => <Reach {...of} reload={reload} close={() => close()} />);
