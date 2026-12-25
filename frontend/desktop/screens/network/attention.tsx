// What is wrong on this page, worst first, each with the one button that fixes or shows it.
import { TriangleAlert } from "lucide-preact";
import type { NetworkRecord, Service } from "../../../src/types";
import { openPage } from "../../nav";
import type { Links } from "./data";
import { adoptC2c } from "./lan";
import type { Act } from "./parts";
import { restart, type ServerInfo } from "./server";

type Notice = { id: string; tone: "bad" | "warn"; title: string; detail: string; button?: string; run?: () => void };
type Props = { network: NetworkRecord; links: Links | null; info: ServerInfo | null; services: Service[]; act: Act };

const tone = (t: string) => (t === "bad" ? "bad" : "warn");

export function Notices({ network: n, links, info, services, act }: Props) {
  const list: Notice[] = [];
  if (n.vpn.state.tone === "bad" || n.vpn.state.tone === "warn") {
    list.push({ id: "vpn", tone: tone(n.vpn.state.tone), title: `VPN: ${n.vpn.state.label}`, detail: n.vpn.state.detail, button: "Restart WireGuard", run: () => void restart(act) });
  }
  for (const node of links?.nodes.filter((x) => x.lost) ?? []) {
    const detail = node.devices.length ? `Used by ${node.devices.join(", ")}.` : "No device uses it as exit node.";
    list.push({ id: `node-${node.name}`, tone: "bad", title: `${node.name} is not answering`, detail, button: "Show", run: () => openPage("/network/vpn/exits") });
  }
  const port = info?.configured ? info.settings.port : "";
  const published = info?.published_port ?? "";
  if (port && published && published !== port) {
    list.push({ id: "port", tone: "bad", title: "Docker passes on another port", detail: `It passes on UDP port ${published}, but the VPN uses ${port}. Set VPN_PORT=${port} in the .env file next to compose.yaml, then run: docker compose up -d` });
  }
  const dns = n.dns.state;
  if (dns.tone === "bad" || dns.tone === "warn") {
    const other = n.dns.clients.needs_update;
    const detail = other > 0 ? `${other} ${other === 1 ? "device uses" : "devices use"} another DNS server and still ${other === 1 ? "sees" : "see"} ads.` : dns.detail;
    list.push({ id: "dns", tone: tone(dns.tone), title: `DNS: ${dns.label}`, detail, button: "Open DNS", run: () => openPage("/network/dns") });
  }
  const down = services.filter((s) => s.state.tone === "bad");
  if (down.length) {
    const title = `${down.length} ${down.length === 1 ? "service is" : "services are"} down`;
    list.push({ id: "services", tone: "bad", title, detail: down.map((s) => s.name).join(", "), button: "Open Docker", run: () => openPage("/apps") });
  }
  if (n.lan.c2c_adoptable) {
    list.push({ id: "c2c", tone: "warn", title: "Device-to-device access is set by hand", detail: "It is in wg0.conf. The app can take it over.", button: "Let the app manage it", run: () => adoptC2c(act) });
  }
  if (!list.length) return null;
  return (
    <ul class="nt-notices" aria-label="Needs attention">
      {list
        .sort((a, b) => Number(a.tone !== "bad") - Number(b.tone !== "bad"))
        .map((x) => (
          <li key={x.id}>
            <span class={x.tone}><TriangleAlert size={17} aria-hidden="true" /></span>
            <span class="nt-grow">
              <b>{x.title}</b> <small>{x.detail}</small>
            </span>
            {x.run && <button type="button" class="dk-btn primary" disabled={act.busy} onClick={x.run}>{x.button}</button>}
          </li>
        ))}
    </ul>
  );
}
