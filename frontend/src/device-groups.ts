// The order of the Devices list in both interfaces: problems first, then servers, computers, and phones
// and others.
import { isWindowsPc, type Device } from "./types";

export const DEVICE_GROUPS = ["Needs you", "Servers", "Computers", "Phones and others"] as const;

export const needsYou = (d: Device) => d.state.tone === "bad" || d.state.tone === "warn";

export function deviceGroup(d: Device): number {
  if (needsYou(d)) return 0;
  if (isWindowsPc(d) || d.type === "laptop" || d.type === "desktop") return 2;
  return d.this_server || d.managed || d.type === "server" ? 1 : 3;
}

export const byGroup = (a: Device, b: Device) => deviceGroup(a) - deviceGroup(b) || a.name.localeCompare(b.name, undefined, { sensitivity: "base" });

export function deviceKind(d: Device): string {
  if (d.this_server) return "This server";
  if (isWindowsPc(d)) return "Windows PC";
  if (d.type) return d.type === "tv" ? "TV" : d.type[0].toUpperCase() + d.type.slice(1);
  return d.managed ? "Server" : "VPN device";
}

/** Device name with its kind appended when another device shares the same name. */
export function deviceLabel(d: Device, all: Device[]): string {
  const key = d.name.trim().toLowerCase();
  if (all.filter((x) => x.name.trim().toLowerCase() === key).length < 2) return d.name;
  const kind = d.this_server ? "This server" : d.managed ? (isWindowsPc(d) ? "Windows PC" : "server") : d.vpn ? "VPN" : deviceKind(d);
  return `${d.name} · ${kind}`;
}

/** Short update summary for device list rows so "security" is never cut off. */
export function shortUpdates(u: Device["updates"]): string {
  if (!u) return "—";
  const rest = Math.max(0, u.pending - u.security);
  const parts: string[] = [];
  if (u.security) parts.push(`${u.security} security`);
  if (rest) parts.push(u.security ? `${rest} more` : `${rest} waiting`);
  if (u.reboot) parts.push("reboot");
  if (parts.length) return parts.join(", ");
  return u.ok ? "Up to date" : "Not checked";
}
