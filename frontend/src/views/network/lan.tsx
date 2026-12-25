import { useEffect, useState } from "preact/hooks";
import { subnetsOverlap } from "../../cidr";
import { useNetwork } from "../../store";
import type { NetLan } from "../../types";
import { op, Pill, Status, useAction } from "./common";
import { Skeleton } from "../../ui";

function LanForm({ lan }: { lan: NetLan }) {
  const act = useAction();
  const splitOn = lan.split_clients.filter((c) => c.has_lan).map((c) => c.name);
  const splitKey = [...splitOn].sort().join("\0");
  const [access, setAccess] = useState(lan.lan_access);
  const [c2c, setC2c] = useState(lan.client_to_client);
  const [subnet, setSubnet] = useState(lan.subnet);
  const [split, setSplit] = useState(splitOn);
  const [byHand, setByHand] = useState(lan.available);
  // New values from the server fill the fields; the form stays mounted so its "Saved." stays too.
  useEffect(() => setAccess(lan.lan_access), [lan.lan_access]);
  useEffect(() => setC2c(lan.client_to_client), [lan.client_to_client]);
  useEffect(() => setSubnet(lan.subnet), [lan.subnet]);
  useEffect(() => setSplit(lan.split_clients.filter((c) => c.has_lan).map((c) => c.name)), [splitKey]);
  useEffect(() => { if (lan.available) setByHand(true); }, [lan.available]);
  const overlap = !!lan.vpn_subnet && !!subnet && subnetsOverlap(subnet, lan.vpn_subnet);
  const toggle = (name: string, on: boolean) => setSplit(on ? [...split, name] : split.filter((n) => n !== name));
  return (
    <form
      class="net-form"
      onSubmit={(e) => {
        e.preventDefault();
        if (overlap) return;
        void act.run(
          () => op<{ clients_changed: string[] }>("network.apply", { lan_access: access, client_to_client: c2c, lan_subnet: subnet, split_clients: split, exact: true }),
          (x) => (x.clients_changed.length ? `Saved. The firewall rules are updated. These devices need their new profile (scan or import it again): ${x.clients_changed.join(", ")}.` : "Saved. The firewall rules are updated."),
        );
      }}
    >
      {!byHand && (
        <p class="muted">
          This server has no private network, which is normal for a rented one: its devices meet over the VPN.{" "}
          <button type="button" class="btn-link" onClick={() => setByHand(true)}>It has one OpsDesk did not find</button>
        </p>
      )}
      {byHand && <><label class="check">
        <input type="checkbox" checked={access} onChange={(e) => setAccess(e.currentTarget.checked)} />
        <span>Let VPN devices reach my LAN</span>
      </label>
      <label class="field">
        <span>LAN subnet</span>
        <input id="lan-subnet" value={subnet} onInput={(e) => setSubnet(e.currentTarget.value)} />
        <span class="sub">
          Detected {lan.detected.device} at {lan.detected.ip || "?"}{lan.default_subnet && `; default ${lan.default_subnet}`}. Use the LAN's range, not the VPN network ({lan.vpn_subnet || "?"}).
        </span>
        {overlap && <span class="error" role="alert">This overlaps the VPN network {lan.vpn_subnet}; devices could not tell them apart.</span>}
      </label></>}
      <label class="check">
        <input type="checkbox" checked={c2c} onChange={(e) => setC2c(e.currentTarget.checked)} />
        <span>Let VPN devices reach each other</span>
      </label>
      {byHand && lan.split_clients.length > 0 && (
        <fieldset class="field">
          <legend>Split-tunnel devices that also use the LAN</legend>
          {lan.split_clients.map((c) => (
            c.managed ? (
              <p class="sub" key={c.name}>
                {c.name}: {c.here ? "already on this network" : <>{c.has_lan ? "on" : "off"}, <a href={`/app/devices/${encodeURIComponent(c.name)}/vpn`}>change it on its page</a></>}
              </p>
            ) : (
              <label class="check" key={c.name}>
                <input type="checkbox" checked={split.includes(c.name)} onChange={(e) => toggle(c.name, e.currentTarget.checked)} />
                <span>{c.name}{c.here && <span class="sub"> on this network right now</span>}</span>
              </label>
            )
          ))}
        </fieldset>
      )}
      <div class="btn-row">
        <button class="btn" type="submit" disabled={act.busy || overlap}>
          {act.busy ? "Saving…" : "Save"}
        </button>
      </div>
      <Status error={act.error} note={act.note} />
    </form>
  );
}

export function LanView() {
  const { network, error } = useNetwork();
  const act = useAction();
  const lan = network?.lan;
  return (
    <>
      {error && <p class="error" role="alert">{error}</p>}
      {!lan && !error && <Skeleton />}
      {lan && (
        <div class="ph-form">
          <section>
            <div class="section-head">
              <h2 class="ph-section">Now</h2>
              <Pill state={lan.state} />
            </div>
            <p class="muted">{lan.state.detail}</p>
            {lan.c2c_adoptable && (
              <div>
                <p class="muted">Device-to-device access is set by hand in wg0.conf. The app can take it over.</p>
                <button
                  type="button"
                  class="btn secondary"
                  disabled={act.busy}
                  onClick={() => void act.run(() => op("network.adopt_c2c", { ack: true }), () => "The app now manages it.")}
                >
                  Let the app manage it
                </button>
                <Status error={act.error} note={act.note} />
              </div>
            )}
          </section>
          <section aria-labelledby="lan-networks">
            <h2 class="ph-section" id="lan-networks">Your networks</h2>
            <ul class="muted">
              <li>
                <strong>VPN network {lan.vpn_subnet || "?"}</strong>: WireGuard's own private addresses. Every device you add gets one, and so does this server's VPN side.
              </li>
              {lan.available && <li>
                <strong>LAN {lan.subnet || "?"}</strong>: the network this server is on ({lan.detected.device || "?"}, {lan.detected.ip || "?"}), the one your printers, NAS and other machines use.
              </li>}
            </ul>
            {lan.available && <p class="muted">The two must be different. Turn on "Let VPN devices reach my LAN" to let devices on the first network reach the second.</p>}
          </section>
          <section aria-labelledby="lan-settings">
            <h2 class="ph-section" id="lan-settings">Settings</h2>
            <LanForm lan={lan} />
          </section>
        </div>
      )}
    </>
  );
}
