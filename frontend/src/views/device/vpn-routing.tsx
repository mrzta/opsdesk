// VPN tunnel, exit-node, LAN, DNS and device-detail sections.
import type { DeviceVpn } from "../../device-store";
import { op } from "../network/common";
import { exitNote, IfDown, type Links, setExit } from "../network/exits";
import type { VpnRun } from "./vpn-types";

export function VpnRoutingSections({
  vpn,
  busy,
  tunnel,
  setTunnel,
  links,
  exitFresh,
  setExitFresh,
  run,
  displayName,
  setDisplayName,
  devType,
  setDevType,
  owner,
  setOwner,
  clientNote,
  setClientNote,
  place,
  setPlace,
}: {
  vpn: DeviceVpn;
  busy: boolean;
  tunnel: "full" | "split";
  setTunnel: (value: "full" | "split") => void;
  links: Links | null;
  exitFresh: boolean;
  setExitFresh: (value: boolean) => void;
  run: VpnRun;
  displayName: string;
  setDisplayName: (value: string) => void;
  devType: string;
  setDevType: (value: string) => void;
  owner: string;
  setOwner: (value: string) => void;
  clientNote: string;
  setClientNote: (value: string) => void;
  place: string;
  setPlace: (value: string) => void;
}) {
  return (
    <div class="cards">
      <section class="card flow" aria-label="Tunnel">
        <h2 class="ph-section">{vpn.lan_exists ? "Tunnel & LAN access" : "Tunnel"}</h2>
        {vpn.managed ? (
          <p class="sub">Only traffic for your networks goes through the VPN. Everything else, public services on {vpn.name} included, keeps its own connection.</p>
        ) : (
          <form class="net-form" onSubmit={(e) => { e.preventDefault(); void run(() => op("clients.set_tunnel", { name: vpn.name, tunnel }), "Tunnel type saved."); }}>
            <fieldset class="field">
              <legend>Tunnel type</legend>
              <label class="check"><input type="radio" name="vpn-tunnel" checked={tunnel === "full"} onChange={() => setTunnel("full")} />Full tunnel (all traffic)</label>
              <label class="check"><input type="radio" name="vpn-tunnel" checked={tunnel === "split"} onChange={() => setTunnel("split")} />Split tunnel (VPN and LAN only)</label>
            </fieldset>
            <p class="sub">{vpn.tunnel_guessed ? "Guessed from AllowedIPs. " : ""}This is only a note for you. To really change it, edit AllowedIPs in the app on the device.</p>
            <div><button type="submit" class="btn secondary" disabled={busy}>Save tunnel type</button></div>
          </form>
        )}

        {!vpn.managed && links && (
          <div class="flow">
            <h3>Exit node</h3>
            {links.nodes.some((n) => n.exit) || links.exits[vpn.name] ? (
              <label class="field">
                <span>Internet traffic goes out through</span>
                <select value={links.exits[vpn.name] ?? ""} disabled={busy} onChange={(e) => { const node = e.currentTarget.value; void run(() => setExit(vpn.name, node).then((r) => setExitFresh(r.new_config)), exitNote(vpn.name, node, false)); }}>
                  <option value="">{links.devices.find((x) => x.name === vpn.name)?.full ? "This server (full VPN)" : "The device's own connection"}</option>
                  {links.nodes.filter((n) => n.exit).map((n) => <option key={n.name} value={n.name}>{n.name}{n.lost ? " (not answering)" : ""}</option>)}
                </select>
              </label>
            ) : (
              <p class="sub">No server is set up as exit node. <a href="/app/network/vpn/exits">Set one up</a></p>
            )}
            <IfDown links={links} device={vpn.name} busy={busy} save={(fn, said) => void run(fn, said)} />
            {exitFresh && <p class="error" role="alert">It only sent VPN traffic until now. Load its config on the device again (scan the QR code) for this to work.</p>}
            <p class="sub">Your LAN stays reachable whichever you choose. To use the VPN for some apps only, choose the apps in the WireGuard app on the device.</p>
          </div>
        )}

        {vpn.lan_exists && (
          <div class="flow">
            <h3>LAN access</h3>
            {vpn.on_lan && !(vpn.managed && vpn.lan_access) && <p class="sub">{vpn.managed ? "It is on the same local network as this server, so there is nothing to turn on." : "It is on the same local network as this server right now. This is for when it is away."}</p>}
            {vpn.on_lan && vpn.managed && !vpn.lan_access ? null : vpn.can_set_lan ? (
              <div class="btn-row">
                <span class="sub">{vpn.lan_access ? "Can reach this server's LAN." : "Cannot reach this server's LAN."}</span>
                <button type="button" class="btn secondary" disabled={busy} onClick={() => void run(() => op("clients.set_lan_access", { name: vpn.name, enabled: !vpn.lan_access }), `${vpn.name} ${vpn.lan_access ? "can no longer" : "can now"} reach the LAN.${vpn.managed ? "" : " Load its config on the device again for this to work."}`)}>
                  {vpn.lan_access ? "Turn off LAN access" : "Allow LAN access"}
                </button>
              </div>
            ) : (
              <p class="sub">{!vpn.lan_global ? <>Turn LAN access on first under <a href="/app/network/vpn/lan">VPN server → Local network</a>.</> : "Its config sends everything through the VPN, so it can already reach the LAN."}</p>
            )}
          </div>
        )}

        <div class="flow">
          <h3>DNS</h3>
          <dl><dt>Status</dt><dd>{vpn.dns.label || "—"}</dd><dt>Today</dt><dd>{vpn.dns.queries} queries · {vpn.dns.blocked} blocked</dd></dl>
          <p class="sub"><a href="/app/network/dns">Manage DNS settings</a></p>
        </div>
      </section>

      <section class="card flow" aria-label="Details and labels">
        <h2 class="ph-section">Details</h2>
        <form class="net-form" onSubmit={(e) => { e.preventDefault(); void run(() => op("clients.rename", { name: vpn.name, display_name: displayName }), "Name saved."); }}>
          <label class="field"><span>Display name</span><input value={displayName} maxLength={120} placeholder={vpn.name} onInput={(e) => setDisplayName(e.currentTarget.value)} /></label>
          <div><button type="submit" class="btn secondary" disabled={busy}>Save name</button></div>
        </form>
        <form class="net-form" onSubmit={(e) => { e.preventDefault(); void run(() => op("clients.set_type", { name: vpn.name, device_type: devType }), "Device type saved."); }}>
          <label class="field"><span>Device type</span><select value={devType} onChange={(e) => setDevType(e.currentTarget.value)}>{vpn.device_types.map((t) => <option key={t.key} value={t.key}>{t.label}</option>)}</select></label>
          <div><button type="submit" class="btn secondary" disabled={busy}>Save type</button></div>
        </form>
        <form class="net-form" onSubmit={(e) => { e.preventDefault(); void run(() => op("clients.set_details", { name: vpn.name, owner, note: clientNote }), "Details saved."); }}>
          <label class="field"><span>Owner</span><input value={owner} maxLength={120} placeholder="e.g. Alex" onInput={(e) => setOwner(e.currentTarget.value)} /></label>
          <label class="field"><span>Note</span><input value={clientNote} maxLength={120} placeholder="e.g. work phone" onInput={(e) => setClientNote(e.currentTarget.value)} /></label>
          <div><button type="submit" class="btn secondary" disabled={busy}>Save details</button></div>
        </form>
        {vpn.endpoint_host && (
          <form class="net-form" onSubmit={(e) => { e.preventDefault(); void run(() => op("clients.set_place", { host: vpn.endpoint_host, place }), "Place label saved."); }}>
            <label class="field"><span>Place label for {vpn.endpoint_host}</span><input value={place} maxLength={60} placeholder={vpn.place_label || "e.g. Home"} onInput={(e) => setPlace(e.currentTarget.value)} /></label>
            <div><button type="submit" class="btn secondary" disabled={busy}>Save place</button></div>
          </form>
        )}
      </section>
    </div>
  );
}
