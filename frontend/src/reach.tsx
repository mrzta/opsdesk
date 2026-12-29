// What a device, or all devices of a person, may reach besides the internet. Without a rule nothing is different: the switches in Settings count.
import { useState } from "preact/hooks";
import { Said, useAct } from "./act";
import { call, read } from "./api";
import { type Device, type Person, readDevices, readPeople, type Rule, useRead } from "./data";
import { ask } from "./modal";

type Net = { lan: { available: boolean; lan_access: boolean; client_to_client: boolean } };
const readNet = () => read<{ network: Net }>("network.summary").then((r) => r.network.lan);

const and = (names: string[]) => (names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}` : names[0] ?? "");

/** Which other devices it reaches, for the end of a sentence. `open`: the switch for all devices. */
export function reachText(rule: Rule, open: boolean, person: string, called: (name: string) => string = (x) => x): string {
  const own = person ? `the other devices of ${person}` : "";
  const home = rule.lan ? "the server's home network" : "";
  switch (rule.mode) {
    case "all": return "every other device";
    case "none": return home || "no other device";
    case "own": return and([own || "no other device", home].filter(Boolean));
    case "some": return and([own, ...rule.people.map((p) => `the devices of ${p}`), ...rule.devices.map(called), home].filter(Boolean));
  }
  return open ? "every other device" : own || "no other device";
}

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
        <strong>Besides the internet {person ? "their devices reach" : "it reaches"} {reachText(rule, net.client_to_client, person ? name : d!.person, called)}</strong>
        <small>{rule.mode ? "By the rule that you chose" : "There is no rule, so the switches in Settings count"}</small>
      </span>
      <button type="button" class="btn secondary" onClick={() => openReach(of, async () => again())}>Change</button>
    </div>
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
  if (!data) return <p class="muted" role="status">Loading…</p>;
  const [net, devices, people] = data;
  const it = d ? d.display : p!.name;
  const theirs = d ? "it" : "they";
  const now = people.find((x) => x.name === whose);
  const without = d && now?.reach.mode
    ? `As ${whose}: ${reachText(now.reach, net.client_to_client, whose, (n) => devices.find((x) => x.name === n)?.display ?? n)}`
    : `The switches in Settings count. Now that is ${reachText({ mode: "", devices: [], people: [], lan: false }, net.client_to_client, whose)}`;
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
          <span>Whose is it?</span>
          <select value={whose} disabled={d.by_app} onChange={(e) => setWhose(e.currentTarget.value)}>
            <option value="">Nobody's, like a guest's</option>
            {people.filter((x) => x.on || x.name === d.person).map((x) => <option key={x.name} value={x.name}>{x.name}</option>)}
          </select>
          {d.by_app && <small>{d.person} signed in with the app on it, so it stays theirs.</small>}
        </label>
      )}
      <fieldset class="choices">
        <legend>What may {theirs} reach besides the internet and the exit nodes?</legend>
        {choice("", "No rule", `${without}.`)}
        {choice("none", "Nothing else", `${it} reaches no other device and does not learn their names.`)}
        {!!whose && choice("own", d ? "Its person's devices" : "Their own devices", `Only the devices of ${whose}.`)}
        {choice("some", "What you choose", whose ? `The devices of ${whose}, and these.` : "Only these.")}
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
        {choice("all", "Everything", net.lan_access ? "Every device, and the network the server is in." : "Every device.")}
      </fieldset>
      {net.lan_access && rule.mode && rule.mode !== "all" && (
        <label class="tick"><input type="checkbox" checked={rule.lan} onChange={() => setRule({ ...rule, lan: !rule.lan })} /><span>Also the network the server is in</span></label>
      )}
      <p class="muted">Whoever {theirs} may reach can answer, but not begin a connection to {d ? "it" : "them"} by that alone.</p>
      <div class="btn-row">
        <button class="btn" disabled={act.busy || (rule.mode === "some" && !rule.devices.length && !rule.people.length)}>{act.busy ? "Saving…" : "Save"}</button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export const openReach = (of: Of, reload: () => Promise<unknown>) =>
  void ask<void>(`What ${of.device ? of.device.display : of.person.name} may reach`, (close) => <Reach {...of} reload={reload} close={() => close()} />);
