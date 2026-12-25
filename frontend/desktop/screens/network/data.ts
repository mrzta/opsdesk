// The calls and wording for exit nodes, the same as the web page's.
import { call, read } from "../../../src/api";
import type { Links } from "../../../src/views/network/exits";

export type { Links };
export type LinkNode = Links["nodes"][number];

export const readLinks = () => read<Links>("links.list");
export const setExit = (device: string, node: string) => call<{ new_config: boolean }>("links.set_exit", { device, node });
export const setFallback = (device: string, node: string, fallback: boolean) => call("links.set_exit", { device, node, fallback });
export const setNode = (name: string, exit: boolean, lans: string[]) => call<{ note: string }>("links.set_node", { name, exit, lans });

export const exitNote = (device: string, node: string, fresh: boolean) =>
  `${device}'s internet now goes out through ${node || "this server"}.${fresh ? " Load its config on the device again (scan its QR code): until then it only sends VPN traffic." : ""}`;

export const fallbackNote = (device: string, node: string, home: boolean) =>
  home ? `${device} uses this server's internet connection while ${node} is not answering.` : `${device} has no internet while ${node} is not answering.`;

/** Where a device's internet comes out, and whether that is a problem now. */
export function route(links: Links, name: string): { at: string; bad: boolean; text: string; dns?: { ok: boolean; text: string } } {
  const at = links.exits[name] ?? "";
  const gone = !!at && !links.nodes.some((n) => n.exit && n.name === at && !n.lost);
  const home = links.home.includes(name);
  const full = links.devices.find((d) => d.name === name)?.full;
  const text = home
    ? `Out through this server until ${at} answers again`
    : gone
      ? `${at} is not answering, so its internet is blocked`
      : at
        ? `Out through ${at}`
        : full
          ? "Out through this server (full VPN)"
          : "Straight out from the device; only VPN traffic comes here";
  return { at, bad: gone && !home, text, dns: gone ? undefined : links.dns[name] };
}
