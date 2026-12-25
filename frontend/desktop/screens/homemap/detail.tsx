// The chosen device's details: what it is, the form that names it, and what can be done with it.
import { useState } from "preact/hooks";
import { ago } from "../../../src/format";
import type { BgJob } from "../../../src/types";
import { canForget, canWake, clock, KINDS, type Act, type Away, type Net, type Node } from "./data";
import { ActStatus, TypeIcon } from "./parts";
import { usePhone } from "../stream/phone";

type Props = {
  node: Node | null;
  net: Net | null;
  away: Away | null;
  job: BgJob | undefined;
  act: Act;
  onClose: () => void;
  onOpen: (id: string) => void;
  onWake: (n: Node) => void;
  onForget: (n: Node) => void;
  onSave: (n: Node, label: string, type: string) => void;
};

export function Detail(props: Props) {
  if (props.away) return <AwayDetail a={props.away} onClose={props.onClose} onOpen={props.onOpen} />;
  if (props.node && props.net) {
    return (
      <NodeDetail
        key={props.node.id}
        n={props.node}
        net={props.net}
        job={props.job}
        act={props.act}
        onClose={props.onClose}
        onOpen={props.onOpen}
        onWake={props.onWake}
        onForget={props.onForget}
        onSave={props.onSave}
      />
    );
  }
  return null;
}

function NodeDetail({ n, net, job, act, onClose, onOpen, onWake, onForget, onSave }: {
  n: Node;
  net: Net;
  job: BgJob | undefined;
  act: Act;
  onClose: () => void;
  onOpen: (id: string) => void;
  onWake: (n: Node) => void;
  onForget: (n: Node) => void;
  onSave: (n: Node, label: string, type: string) => void;
}) {
  const [label, setLabel] = useState(n.label || (n.known && n.named ? n.name : n.own_name));
  const [type, setType] = useState(n.type);
  const phone = usePhone();
  const waking = job?.state === "running";
  const facts: [string, string][] = [
    ["Address", n.ip],
    ["Made by", n.vendor || (n.private ? "Hidden: it uses a private address" : "Unknown")],
    ["Hardware address", n.mac],
    ...(n.guest_of ? [["Virtual machine on", n.guest_of] as [string, string]] : []),
    ...(n.vpn ? [["VPN", n.vpn === "on" ? "Connected" : "Not connected"] as [string, string]] : []),
    ...(n.first_seen ? [["First seen", clock(n.first_seen)], ["Last seen", ago(n.last_seen)]] as [string, string][] : []),
  ];
  const save = () => onSave(n, label.trim() === n.own_name && !n.label ? "" : label.trim(), type);

  return (
    <>
      <div class="mp-dhead">
        <span class="mp-dicon"><TypeIcon type={n.type} role={n.role} size={24} /></span>
        <div class="mp-dtitle">
          <h2 class="ph-section">{n.name}</h2>
          <small>{n.online ? "Online now" : n.last_seen ? `Last seen ${ago(n.last_seen)}` : "Offline"}</small>
        </div>
        <button type="button" class="dk-link" onClick={onClose}>Close</button>
      </div>
      {phone && <ActStatus act={act} />}
      {!n.known && (
        <div class="mp-new">
          <p>It joined {ago(n.first_seen)} and was not here before.</p>
          <p class="mp-muted">
            {phone
              ? <>Not yours? Block it and change the Wi-Fi password on <a class="mp-routerlink" href={`http://${net.gateway}`} target="_blank" rel="noreferrer">your router ({net.gateway})</a>.</>
              : <>Not yours? Block it and change the Wi-Fi password on your router ({net.gateway}).</>}
          </p>
        </div>
      )}
      <form
        class="mp-form"
        onSubmit={(e) => {
          e.preventDefault();
          save();
        }}
      >
        <label class="mp-field">
          Name
          <input type="text" maxLength={40} value={label} placeholder="Kitchen tablet" onInput={(e) => setLabel(e.currentTarget.value)} />
        </label>
        <label class="mp-field">
          What it is
          <select value={type} onChange={(e) => setType(e.currentTarget.value)}>
            {KINDS.map(([k, w]) => <option key={k} value={k}>{w}</option>)}
          </select>
        </label>
        <div class="mp-btns">
          <button type="submit" class="dk-btn primary" disabled={act.busy}>{n.known ? "Save" : "It's mine"}</button>
          {n.device && <button type="button" class="dk-btn" onClick={() => onOpen(n.device)}>Open its page</button>}
          {canWake(n) && <button type="button" class="dk-btn" disabled={waking || act.busy} onClick={() => onWake(n)}>Wake</button>}
          {canForget(n) && <button type="button" class="dk-btn danger" disabled={act.busy} onClick={() => onForget(n)}>Forget</button>}
        </div>
      </form>
      {job && waking && <p class="mp-muted" role="status">{job.detail || "Sending the signal"}…</p>}
      {job && !waking && <p class={job.state === "done" ? "mp-ok" : "mp-err"} role="status">{job.detail}</p>}
      <dl class="mp-facts">
        {facts.map(([k, v]) => (
          <div class="mp-fact" key={k}>
            <dt>{k}</dt>
            <dd>{v}</dd>
          </div>
        ))}
      </dl>
    </>
  );
}

function AwayDetail({ a, onClose, onOpen }: { a: Away; onClose: () => void; onOpen: (id: string) => void }) {
  return (
    <>
      <div class="mp-dhead">
        <span class="mp-dicon"><TypeIcon type={a.type} role={a.here ? "opsdesk" : ""} size={24} /></span>
        <div class="mp-dtitle">
          <h2 class="ph-section">{a.name}</h2>
          <small>{a.state.label}</small>
        </div>
        <button type="button" class="dk-link" onClick={onClose}>Close</button>
      </div>
      <dl class="mp-facts">
        <div class="mp-fact"><dt>Address</dt><dd>{a.address || "On the VPN"}</dd></div>
        <div class="mp-fact"><dt>Last seen</dt><dd>{a.last_seen ? ago(a.last_seen) : "Never"}</dd></div>
        <div class="mp-fact"><dt>Where</dt><dd>{a.here ? "This server" : a.server ? "One of your servers" : "Connected through the VPN"}</dd></div>
      </dl>
      <div class="mp-btns">
        <button type="button" class="dk-btn primary" onClick={() => onOpen(a.id)}>Open its page</button>
      </div>
    </>
  );
}
