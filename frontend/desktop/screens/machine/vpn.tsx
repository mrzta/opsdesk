// VPN access: connection, profile, invite link, where its traffic goes, data used and expiry.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../../src/api";
import { useClientRate, type DeviceVpn } from "../../../src/device-store";
import { ago, bytes, rate } from "../../../src/format";
import { load } from "../../../src/store";
import type { Links } from "../../../src/views/network/exits";
import { openPage } from "../../nav";
import { errText } from "../../pieces";
import { Btn, confirmAsk, Facts, op, Said, Split, useAct, type Act, type Item } from "./parts";
import type { SectionProps } from "./types";
import { DataUsed, Expiry } from "./usage";
import { copyText } from "../../../src/crash";

function Profile({ vpn }: { vpn: DeviceVpn }) {
  const name = encodeURIComponent(vpn.name);
  if (!vpn.profile_available) return <p>This PC made its own private key, so the server has no QR code or configuration to download. If it loses the key, add a new PC.</p>;
  return (
    <>
      <p>Scan in the WireGuard app, or download the file. Both contain this device's private key.</p>
      <img class="mt-qr" src={`/api/v1/files/clients/${name}/qr.svg`} alt={`QR code for ${vpn.name}`} width={260} height={260} />
      <a class="dk-btn mt-btn" href={`/api/v1/files/clients/${name}/config`} download>Download {vpn.name}.conf</a>
    </>
  );
}

type Reveal = { url: string; expires: number };

function Invite({ vpn, act, reveal, setReveal }: { vpn: DeviceVpn; act: Act; reveal: Reveal | null; setReveal: (r: Reveal | null) => void }) {
  const [ttl, setTtl] = useState("24h");
  const [copied, setCopied] = useState(false);
  async function create() {
    const r = await act.run(() => op<{ token: string; expires: number }>("invites.create", { name: vpn.name, ttl }), "Invite link created.");
    if (r?.token) {
      setReveal({ url: `${location.origin}/i/${r.token}`, expires: r.expires });
      setCopied(false);
    }
  }
  async function revoke() {
    if (!(await confirmAsk("Revoke the invite link?", "The link stops working at once.", "Revoke", true))) return;
    setReveal(null);
    await act.run(() => op("invites.revoke", { name: vpn.name }), "Invite link revoked.");
  }
  const i = vpn.invite;
  return (
    <>
      {reveal && (
        <>
          <p><strong>Shown once. Copy it now.</strong> Opening it once uses it up. The device must be able to open this address.</p>
          <pre class="mt-pre">{reveal.url}</pre>
          <div class="mt-buttons">
            <Btn onClick={() => void copyText(reveal.url).then((ok) => ok && setCopied(true))}>{copied ? "Copied" : "Copy link"}</Btn>
            <span class="dk-muted">Expires {new Date(reveal.expires * 1000).toLocaleString()}</span>
          </div>
        </>
      )}
      {i ? (
        <Facts rows={[["Status", i.state === "active" ? "Ready to use" : i.state], ["Created", ago(i.created)], ["Expires", new Date(i.expires * 1000).toLocaleString()], ["Used", i.used_at > 0 && `${ago(i.used_at)}${i.used_ip ? ` from ${i.used_ip}` : ""}`]]} />
      ) : (
        <p class="dk-muted">No invite link yet. A one-time link is safer than sending the file.</p>
      )}
      <div class="mt-buttons">
        <select aria-label="Link lasts" value={ttl} onChange={(e) => setTtl(e.currentTarget.value)}>
          <option value="1h">1 hour</option><option value="24h">24 hours</option><option value="7d">7 days</option>
        </select>
        <Btn kind="primary" disabled={act.busy} onClick={() => void create()}>Create link</Btn>
        {i?.active && <Btn disabled={act.busy} onClick={() => void revoke()}>Revoke link</Btn>}
      </div>
    </>
  );
}

function Internet({ vpn, act }: { vpn: DeviceVpn; act: Act }) {
  const [tunnel, setTunnel] = useState(vpn.tunnel);
  const [links, setLinks] = useState<Links | null>(null);
  const [error, setError] = useState("");
  const [fresh, setFresh] = useState(false);
  const readLinks = () => read<Links>("links.list").then((r) => (setLinks(r), setError("")), (e) => setError(errText(e)));
  useEffect(() => {
    if (!vpn.managed) void readLinks();
  }, [vpn.name]);
  if (vpn.managed) return <p>Only traffic for your networks goes through the VPN. Everything else, public services on {vpn.name} included, keeps its own connection.</p>;
  const at = links?.exits[vpn.name] ?? "";
  async function setExit(node: string) {
    const r = await act.run(
      () => op<{ new_config: boolean }>("links.set_exit", { device: vpn.name, node }),
      `${vpn.name}'s internet now goes out through ${node || "this server"}.`,
    );
    if (r) setFresh(r.new_config);
    await readLinks();
  }
  async function setFallback(home: boolean) {
    await act.run(
      () => op("links.set_exit", { device: vpn.name, node: at, fallback: home }),
      home ? `${vpn.name} uses this server's internet connection while ${at} is not answering.` : `${vpn.name} has no internet while ${at} is not answering.`,
    );
    await readLinks();
  }
  return (
    <>
      <form class="mt-form" onSubmit={(e) => (e.preventDefault(), void act.run(() => op("clients.set_tunnel", { name: vpn.name, tunnel }), "Tunnel type saved."))}>
        <label class="mt-check"><input type="radio" name="mt-tunnel" checked={tunnel === "full"} onChange={() => setTunnel("full")} />Full tunnel (all traffic)</label>
        <label class="mt-check"><input type="radio" name="mt-tunnel" checked={tunnel === "split"} onChange={() => setTunnel("split")} />Split tunnel (VPN and LAN only)</label>
        <p class="dk-muted">{vpn.tunnel_guessed ? "Guessed from AllowedIPs. " : ""}This is only a note for you. To change it, edit AllowedIPs in the app on the device.</p>
        <Btn submit disabled={act.busy}>Save tunnel type</Btn>
      </form>
      <strong>Exit node</strong>
      {error && <p class="dk-err" role="alert">{error}</p>}
      {!links && !error && <p class="dk-muted" role="status">Loading…</p>}
      {links && (links.nodes.some((n) => n.exit) || at ? (
        <>
          <label class="mt-field">
            <span>Internet traffic goes out through</span>
            <select value={at} disabled={act.busy} onChange={(e) => void setExit(e.currentTarget.value)}>
              <option value="">{links.devices.find((x) => x.name === vpn.name)?.full ? "This server (full VPN)" : "The device's own connection"}</option>
              {links.nodes.filter((n) => n.exit).map((n) => <option key={n.name} value={n.name}>{n.name}{n.lost ? " (not answering)" : ""}</option>)}
            </select>
          </label>
          {at && (
            <label class="mt-field">
              <span>If {at} stops answering</span>
              <select value={links.fallback.includes(vpn.name) ? "home" : "block"} disabled={act.busy} onChange={(e) => void setFallback(e.currentTarget.value === "home")}>
                <option value="block">Block its internet</option><option value="home">Use this server's internet</option>
              </select>
            </label>
          )}
        </>
      ) : (
        <p class="dk-muted">No server is set up as exit node. <button type="button" class="dk-link" onClick={() => openPage("/network/vpn/exits")}>Set one up</button></p>
      ))}
      {fresh && <p class="mt-warn" role="alert">It only sent VPN traffic until now. Load its config on the device again (scan the QR code) for this to work.</p>}
      <p class="dk-muted">Your LAN stays reachable whichever you choose. To use the VPN for some apps only, choose them in the WireGuard app on the device.</p>
    </>
  );
}

function Lan({ vpn, act }: { vpn: DeviceVpn; act: Act }) {
  const set = async () => {
    if (vpn.lan_access && !(await confirmAsk(`Turn off LAN access for ${vpn.name}?`, "It can no longer reach this server's local network.", "Turn off", true))) return;
    await act.run(
      () => op("clients.set_lan_access", { name: vpn.name, enabled: !vpn.lan_access }),
      `${vpn.name} ${vpn.lan_access ? "can no longer" : "can now"} reach the LAN.${vpn.managed ? "" : " Load its config on the device again for this to work."}`,
    );
  };
  return (
    <>
      {vpn.on_lan && !(vpn.managed && vpn.lan_access) && <p>{vpn.managed ? "It is on the same local network as this server, so there is nothing to turn on." : "It is on the same local network as this server right now. This is for when it is away."}</p>}
      {vpn.on_lan && vpn.managed && !vpn.lan_access ? null : vpn.can_set_lan ? (
        <>
          <p>{vpn.lan_access ? "Can reach this server's LAN." : "Cannot reach this server's LAN."}</p>
          <Btn disabled={act.busy} onClick={() => void set()}>{vpn.lan_access ? "Turn off LAN access" : "Allow LAN access"}</Btn>
        </>
      ) : !vpn.lan_global ? (
        <p>Turn LAN access on first under <button type="button" class="dk-link" onClick={() => openPage("/network/vpn/lan")}>VPN server, Local network</button>.</p>
      ) : (
        <p>Its config sends everything through the VPN, so it can already reach the LAN.</p>
      )}
    </>
  );
}

export function Vpn({ device, detail, reload }: SectionProps) {
  const vpn = detail.vpn;
  const live = useClientRate(device.vpn?.name ?? "");
  const act = useAct(async () => {
    await load();
    reload();
  });
  const [reveal, setReveal] = useState<Reveal | null>(null);
  const [expiry, setExpiry] = useState("7d");
  if (!vpn) return <p class="dk-muted">This device has no VPN access.</p>;
  const name = vpn.name;
  const expired = vpn.expiry.state === "expired";
  const enable = { label: "Enable VPN access", disabled: act.busy, run: () => void act.run(() => op("clients.enable", { name, ...(expired ? { expiry } : {}) }), "VPN access enabled.") };
  const disable = {
    label: "Disable VPN access",
    danger: true,
    disabled: act.busy,
    run: () => void confirmAsk(`Disable ${name}?`, "This device will not be able to connect and any active invite link is revoked.", "Disable", true).then((ok) => ok && act.run(() => op("clients.disable", { name }), "VPN access disabled.")),
  };
  const state = vpn.enabled ? "Enabled" : expired ? "Expired" : "Turned off";
  // The QR code is what people come here for, so it is open from the start. A PC that made its own key has none.
  const profile: Item = { id: "profile", title: vpn.profile_available ? "QR code" : "No QR code", detail: () => <Profile vpn={vpn} /> };
  const items: Item[] = [
    ...(vpn.profile_available ? [profile] : []),
    {
      id: "connection",
      title: "Connection",
      sub: state,
      tone: vpn.enabled ? "ok" : "warn",
      fix: vpn.enabled ? undefined : enable,
      del: vpn.enabled ? disable : undefined,
      menu: [{ label: "Remove VPN profile…", danger: true, run: () => openPage(`/devices/${encodeURIComponent(device.id)}/settings`) }],
      detail: () => (
        <>
          {expired && !vpn.enabled && (
            <label class="mt-field">
              <span>New expiry</span>
              <select value={expiry} onChange={(e) => setExpiry(e.currentTarget.value)}>
                <option value="never">Never expires</option><option value="1d">1 day</option><option value="7d">7 days</option><option value="30d">30 days</option>
              </select>
            </label>
          )}
          <Facts rows={[
            ["Profile", name],
            ["Status", state],
            ["IPv4", vpn.ip || "None"],
            ["IPv6", vpn.ip6],
            ["Last handshake", vpn.handshake ? ago(vpn.handshake) : "Never"],
            ["Now", live ? `${rate(live[1])} down, ${rate(live[0])} up` : "No traffic"],
            ["Since it connected", `${bytes(vpn.tx)} down, ${bytes(vpn.rx)} up`],
            ["Connects from", vpn.endpoint && `${vpn.place_label ? `${vpn.place_label}, ` : ""}${vpn.endpoint}`],
            ["Created", vpn.created ? ago(vpn.created) : ""],
            ["DNS", vpn.dns.label || "None"],
            ["DNS today", `${vpn.dns.queries} lookups, ${vpn.dns.blocked} blocked`],
          ]} />
          <button type="button" class="dk-link" onClick={() => openPage("/network/dns")}>DNS settings</button>
          {vpn.enabled && <Btn disabled={act.busy} onClick={disable.run}>Disable VPN access</Btn>}
        </>
      ),
    },
    { id: "invite", title: "One-time invite link", sub: vpn.invite?.active ? "Ready" : "", detail: () => <Invite vpn={vpn} act={act} reveal={reveal} setReveal={setReveal} /> },
    { id: "internet", title: "Internet and exit node", sub: vpn.tunnel === "full" ? "Full" : "Split", detail: () => <Internet vpn={vpn} act={act} /> },
    ...(vpn.lan_exists ? [{ id: "lan", title: "LAN access", sub: vpn.lan_access || vpn.on_lan ? "Yes" : "", detail: () => <Lan vpn={vpn} act={act} /> }] : []),
    {
      id: "data",
      title: "Data used and limit",
      sub: bytes(vpn.usage.month_total),
      tone: vpn.usage.cap_bytes && vpn.usage.month_total >= vpn.usage.cap_bytes * 0.8 ? "warn" : undefined,
      detail: () => <DataUsed device={device} vpn={vpn} act={act} />,
    },
    { id: "expiry", title: "Expiry", sub: expired ? "Expired" : vpn.expiry.state === "none" ? "Never" : "Set", tone: expired ? "bad" : undefined, detail: () => <Expiry vpn={vpn} act={act} /> },
    ...(vpn.profile_available ? [] : [profile]),
  ];
  return (
    <>
      <Said act={act} />
      <Split label="VPN and QR code" items={items} />
    </>
  );
}
