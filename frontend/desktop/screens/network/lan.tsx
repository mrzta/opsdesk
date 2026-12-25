// The local network settings of this server.
import { useState } from "preact/hooks";
import { call } from "../../../src/api";
import { subnetsOverlap } from "../../../src/cidr";
import type { NetLan } from "../../../src/types";
import { openPage } from "../../nav";
import { toneClass } from "../../pieces";
import type { Act } from "./parts";

export const adoptC2c = (act: Act) => void act.run(() => call("network.adopt_c2c", { ack: true }), () => "The app now manages it.");

export function Lan({ lan, act }: { lan: NetLan; act: Act }) {
  return (
    <div class="ph-form">
      <p>
        <span class={toneClass(lan.state.tone)}>{lan.state.label}.</span> <span class="dk-muted">{lan.state.detail}</span>
      </p>
      {lan.c2c_adoptable && (
        <p class="dk-muted">
          Device-to-device access is set by hand in wg0.conf. The app can take it over.{" "}
          <button type="button" class="dk-btn" disabled={act.busy} onClick={() => adoptC2c(act)}>Let the app manage it</button>
        </p>
      )}
      <dl class="nt-facts">
        <dt>VPN network</dt>
        <dd>
          {lan.vpn_subnet || "?"}
          <small>WireGuard's own private addresses. Every device gets one, and so does this server.</small>
        </dd>
        {lan.available && (
          <>
            <dt>LAN</dt>
            <dd>
              {lan.subnet || "?"}
              <small>The network this server is on ({lan.detected.device || "?"}, {lan.detected.ip || "?"}), with your printers, NAS and other machines. It must differ from the VPN network.</small>
            </dd>
          </>
        )}
      </dl>
      {/* made again when the server's values change, so the form never shows old ones */}
      <LanForm key={JSON.stringify([lan.lan_access, lan.client_to_client, lan.subnet])} lan={lan} act={act} />
    </div>
  );
}

function LanForm({ lan, act }: { lan: NetLan; act: Act }) {
  const [access, setAccess] = useState(lan.lan_access);
  const [c2c, setC2c] = useState(lan.client_to_client);
  const [subnet, setSubnet] = useState(lan.subnet);
  const [split, setSplit] = useState(lan.split_clients.filter((c) => c.has_lan).map((c) => c.name));
  const [byHand, setByHand] = useState(lan.available);
  const overlap = !!lan.vpn_subnet && !!subnet && subnetsOverlap(subnet, lan.vpn_subnet);
  return (
    <form
      class="nt-form"
      onSubmit={(e) => {
        e.preventDefault();
        if (overlap) return;
        void act.run(
          () => call<{ clients_changed: string[] }>("network.apply", { lan_access: access, client_to_client: c2c, lan_subnet: subnet, split_clients: split, exact: true }),
          (x) => (x.clients_changed.length ? `Saved. The firewall rules are updated. These devices need their new profile (scan or import it again): ${x.clients_changed.join(", ")}.` : "Saved. The firewall rules are updated."),
        );
      }}
    >
      {!byHand && (
        <p class="dk-muted">
          This server has no private network, which is normal for a rented one: its devices meet over the VPN.{" "}
          <button type="button" class="dk-link" onClick={() => setByHand(true)}>It has one OpsDesk did not find</button>
        </p>
      )}
      {byHand && (
        <>
          <label class="nt-tick">
            <input type="checkbox" checked={access} onChange={(e) => setAccess(e.currentTarget.checked)} />
            <span>Let VPN devices reach my LAN</span>
          </label>
          <label class="nt-field">
            <span>LAN subnet</span>
            <input value={subnet} onInput={(e) => setSubnet(e.currentTarget.value)} />
            <small>
              Detected {lan.detected.device} at {lan.detected.ip || "?"}
              {lan.default_subnet && `; default ${lan.default_subnet}`}. Use the LAN's range, not the VPN network ({lan.vpn_subnet || "?"}).
            </small>
          </label>
          {overlap && <p class="dk-err" role="alert">This overlaps the VPN network {lan.vpn_subnet}; devices could not tell them apart.</p>}
        </>
      )}
      <label class="nt-tick">
        <input type="checkbox" checked={c2c} onChange={(e) => setC2c(e.currentTarget.checked)} />
        <span>Let VPN devices reach each other</span>
      </label>
      {byHand && lan.split_clients.length > 0 && (
        <fieldset>
          <legend>Split-tunnel devices that also use the LAN</legend>
          {lan.split_clients.map((c) =>
            c.managed ? (
              <p class="dk-muted" key={c.name}>
                {c.name}:{" "}
                {c.here ? (
                  "already on this network"
                ) : (
                  <>
                    {c.has_lan ? "on" : "off"}, <button type="button" class="dk-link" onClick={() => openPage(`/devices/${encodeURIComponent(c.name)}/vpn`)}>change it on its page</button>
                  </>
                )}
              </p>
            ) : (
              <label class="nt-tick" key={c.name}>
                <input type="checkbox" checked={split.includes(c.name)} onChange={(e) => setSplit(e.currentTarget.checked ? [...split, c.name] : split.filter((n) => n !== c.name))} />
                <span>
                  {c.name}
                  {c.here && <small> on this network right now</small>}
                </span>
              </label>
            ),
          )}
        </fieldset>
      )}
      <div class="nt-head">
        <button type="submit" class="dk-btn primary" disabled={act.busy || overlap}>{act.busy ? "Saving…" : "Save"}</button>
      </div>
    </form>
  );
}
