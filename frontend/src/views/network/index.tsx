// The VPN page: is it running, the devices connected now, then a short summary of the other parts, each at
// /app/network/<part>. Everything renders from the one network record in the store (filled from /api/v1
// and kept current by the stream).
import { ChevronRight } from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import { ago, rate } from "../../format";
import { loadNetwork, useDevices, useNetwork, useServices, useTick } from "../../store";
import { useSteadyRates } from "../../steady";
import { PanelError, St } from "../dash/bits";
import { PageHead } from "../../page-head";
import { VpnHead } from "./vpn-head";
import { DnsView } from "./dns";
import { type Links, readLinks } from "./exits";
import { OnlineView } from "./online";
import { VpnPage } from "./vpn-page";
import { Skeleton } from "../../ui";
import { failText } from "../../crash";
import { vpnAnswer, vpnPeerState, vpnSeenText } from "../../vpn-state";
import { deviceLabel } from "../../device-groups";
import "../device.css";

const dot = (t: string) => (t === "ok" || t === "warn" || t === "bad" ? t : "idle") as "ok" | "warn" | "bad" | "idle";

function Fact({ k, v }: { k: string; v: string }) {
  return (
    <div class="fact">
      <span>{k}</span>
      <span class="num">{v}</span>
    </div>
  );
}

/** The title of a panel opens the page it sums up. */
function PanelLink({ to, children }: { to: string; children: string }) {
  return <h2 class="ph-section"><a class="pn-link" href={`/app/network/${to}`}>{children}<ChevronRight size={17} aria-hidden="true" /></a></h2>;
}

function Summary() {
  const { network: n, error, cached, timedOut } = useNetwork();
  const { services } = useServices();
  const { devices } = useDevices();
  const rates = useSteadyRates();
  useTick(15);
  const [links, setLinks] = useState<Links | null>(null);
  const [linksError, setLinksError] = useState("");
  const loadLinks = () => readLinks().then((r) => (setLinks(r), setLinksError("")), (e) => setLinksError(failText(e)));
  useEffect(() => void loadLinks(), []);
  const answer = vpnAnswer(n, error, "page", { cached, timedOut, devices, rates });
  const peerRank = (d: typeof devices[number]) => (d.vpn?.online ? 0 : d.vpn?.handshake ? 1 : d.vpn?.enabled ? 2 : 3);
  const peers = devices.filter((d) => d.vpn).sort((a, b) => peerRank(a) - peerRank(b) || a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
  const onlinePeers = peers.filter((d) => d.vpn?.online).length;
  const vpnTotal = n ? n.vpn.peers_total : peers.length;
  const vpnOnline = n ? n.vpn.peers_online : onlinePeers;
  const openNote = [answer.asOf, answer.detail].filter(Boolean).join(" · ");
  const header = (
    <>
      {openNote && <p class="s">{openNote}</p>}
      {error && <PanelError what="VPN" message={error} retry={() => void loadNetwork()} />}
      <section aria-label="VPN devices">
        <ul class="vpn-list">
          {peers.map((d) => {
            const v = d.vpn!;
            const st = vpnPeerState(v);
            const to = `/app/devices/${encodeURIComponent(d.id)}/vpn`;
            const bits = [v.ip, vpnSeenText(v), v.endpoint ? `from ${v.endpoint}` : ""].filter(Boolean);
            return (
              <li key={d.id}>
                <a class="vpn-dev" href={to}>
                  <strong>{deviceLabel(d, devices)}</strong>
                  <small>{bits.map((b, i) => <span key={i}>{i > 0 ? `· ${b}` : b}</span>)}</small>
                </a>
                <St tone={dot(st.tone)}>{st.label}</St>
                <a class="vpn-qr" href={to} aria-label={`QR code for ${d.name}`}>QR code</a>
              </li>
            );
          })}
        </ul>
        {vpnTotal === 0 && n ? (
          <p class="s">No devices on the VPN yet. <a href="/app/add">Add a device</a></p>
        ) : (
          <p class="s">{vpnOnline === 0 && vpnTotal > 0 && "Nothing is connected right now. "}<a href="/app/devices">All devices</a></p>
        )}
      </section>
    </>
  );
  if (!n) {
    return (
      <div class="board vpn-page">
        <VpnHead on="Connected" />
        <div class="vpn-body">
          {header}
          {!error && !timedOut && <Skeleton />}
        </div>
      </div>
    );
  }
  const sc = n.services.counts;
  const svcTotal = (sc.up ?? 0) + (sc.slow ?? 0) + (sc.down ?? 0);
  const down = Object.values(services).filter((s) => s.state.tone === "bad");
  const b = n.dns.blocking;
  const dnsOn = n.dns.service.running;
  const vit = [
    { k: "Up for", v: n.vpn.up_since ? ago(n.vpn.up_since).replace(" ago", "") : "—", of: "", sub: "Since the VPN last started", tone: "" },
    { k: "Download now", v: rates ? rate(rates.down) : "—", of: "", sub: "Average of 30 seconds", tone: "" },
    { k: "Upload now", v: rates ? rate(rates.up) : "—", of: "", sub: "Average of 30 seconds", tone: "" },
    { k: "DNS lookups today", v: dnsOn ? b.queries_today.toLocaleString() : "—", of: "", sub: dnsOn ? "Answered by this server" : n.dns.state.detail, tone: dnsOn ? "" : "warn" },
    { k: "Blocked today", v: dnsOn ? `${b.blocked_pct_today}%` : "—", of: "", sub: dnsOn ? `${b.blocked_today.toLocaleString()} ads and trackers` : "DNS is not running", tone: "" },
    { k: "Services answering", v: svcTotal ? `${sc.up ?? 0}` : "—", of: svcTotal ? `of ${svcTotal}` : "", sub: down.length ? `${down.map((s) => s.name).join(", ")} ${down.length === 1 ? "is" : "are"} down` : svcTotal ? "All answering" : "No checks yet", tone: down.length ? "bad" : "" },
  ];
  return (
    <div class="board vpn-page">
      <VpnHead on="Connected" />
      <div class="vpn-body">
      {header}
      <ul class="vs" aria-label="VPN at a glance">
        {vit.map((v) => (
          <li key={v.k}>
            <div class={v.tone}>
              <small>{v.k}</small>
              <strong>{v.v}{v.of && <span class="of"> {v.of}</span>}</strong>
              <small>{v.sub}</small>
            </div>
          </li>
        ))}
      </ul>

      <div class="grid12">
        <section class="pn w6" aria-label="Exit nodes">
          <div class="pn-h"><PanelLink to="vpn/exits">Exit nodes</PanelLink><span class="s">Where devices reach the internet</span></div>
          {linksError ? (
            <PanelError what="Exit nodes" message={linksError} retry={() => void loadLinks()} />
          ) : (
            <div class="facts">
              <Fact k="Servers used as exit node" v={links ? links.nodes.filter((x) => x.exit).map((x) => (x.lost ? `${x.name} (not answering)` : x.name)).join(", ") || "None" : "…"} />
              <Fact k="Devices using one" v={links ? Object.entries(links.exits).map(([d, x]) => `${d} through ${x}`).join(", ") || "None" : "…"} />
              <Fact k="Local networks offered by servers" v={links ? links.lans.map((l) => l.net).join(", ") || "None" : "…"} />
            </div>
          )}
        </section>

        <section class="pn w6 wd" aria-label="Local network">
          <div class="pn-h"><PanelLink to="vpn/lan">Local network</PanelLink><St tone={dot(n.lan.state.tone)}>{n.lan.state.label}</St></div>
          <div class="facts">
            {n.lan.available ? <Fact k="VPN devices reach this server's LAN" v={n.lan.lan_access ? "On" : "Off"} /> : <Fact k="Private network" v="None on this server" />}
            <Fact k="VPN devices reach each other" v={n.lan.client_to_client ? "On" : "Off"} />
            {n.lan.available && <>
              <Fact k="LAN network" v={n.lan.subnet || "—"} />
              <Fact k="LAN interface" v={n.lan.detected.device || "—"} />
              <Fact k="Devices that get it" v={n.lan.split_clients.filter((c) => c.has_lan).length ? String(n.lan.split_clients.filter((c) => c.has_lan).length) : "None"} />
            </>}
          </div>
        </section>

        <section class="pn w8 wd" aria-label="DNS and ad blocking">
          <div class="pn-h"><PanelLink to="dns">DNS and ad blocking</PanelLink><St tone={dot(n.dns.state.tone)}>{n.dns.state.label}</St></div>
          <div class="facts two-up">
            <Fact k="Block ads, trackers and malware" v={b.enabled ? "On" : "Off"} />
            <Fact k="Update the lists every night" v={b.nightly ? "On" : "Off"} />
            <Fact k="Domains on block lists" v={b.domains_blocked.toLocaleString()} />
            <Fact k="Asks upstream" v={n.dns.upstreams.join(", ") || "—"} />
            <Fact k="Names for VPN devices" v={n.dns.internal.enabled ? n.dns.internal.zone || "On" : "Off"} />
          </div>
          {(n.dns.clients.needs_update > 0 || b.paused_until > 0) && (
            <div class="pb">
              {n.dns.clients.needs_update > 0 && (
                <p class="warn-line">
                  {n.dns.clients.needs_update} {n.dns.clients.needs_update === 1 ? "device uses" : "devices use"} another DNS server, so {n.dns.clients.needs_update === 1 ? "it still sees" : "they still see"} ads.
                </p>
              )}
              {b.paused_until > 0 && <p class="s">Blocking is paused for now.</p>}
            </div>
          )}
        </section>

        <section class="pn w4" aria-label="Domains">
          <div class="pn-h"><PanelLink to="domains">Domains</PanelLink><span class="s">Names only VPN devices see</span></div>
          <div class="facts">
            <Fact k="Private domains" v={n.dns.internal.zones.join(", ") || "None"} />
            <Fact k="Names in them" v={String(n.dns.internal.records.length)} />
          </div>
        </section>

        <section class="pn w12" aria-label="Server">
          <div class="pn-h"><PanelLink to="vpn">Server</PanelLink><St tone={dot(n.vpn.state.tone)}>{n.vpn.state.label}</St></div>
          <div class="facts">
            <Fact k="Interface" v={n.vpn.interface || "—"} />
            <Fact k="Port" v={n.vpn.port ? String(n.vpn.port) : "—"} />
            <Fact k="VPN network" v={n.lan.vpn_subnet || "—"} />
            <Fact k="Keep-alive" v={n.vpn.defaults.keepalive ? `${n.vpn.defaults.keepalive} seconds` : "—"} />
            <Fact k="DNS for new devices" v={n.vpn.defaults.dns.join(", ") || "—"} />
          </div>
        </section>
      </div>
      </div>
    </div>
  );
}

/** `part` is what follows /network/: "vpn", "vpn/exits", "vpn/lan", "dns", "domains/online". */
export function NetworkView({ part }: { part: string }) {
  if (part === "") return <Summary />;
  if (part === "vpn" || part === "vpn/exits" || part === "vpn/lan") return <VpnPage section={part.slice("vpn/".length)} />;
  if (part === "dns") return <DnsView />;
  if (part === "domains/online") return <OnlineView />;
  return (
    <div class="board vpn-page">
      <PageHead title="Page not found" back={{ label: "VPN", href: "/app/network" }} />
    </div>
  );
}
