// The one sentence about the VPN that Home and the VPN page open with, on the website and in the app.
import { ago } from "./format";
import type { CachedVpn } from "./store";
import type { Device, NetworkRecord, Rates, Tone, Vpn } from "./types";

const PAGE: Record<string, string> = { up: "VPN is running", down: "VPN is not running", partial: "VPN needs a look", unknown: "VPN state is unknown" };
const HOME: Record<string, string> = { up: "Your VPN is on", down: "Your VPN is off", partial: "Your VPN needs a look", unknown: "Your VPN's state is unknown" };

export type VpnAnswer = { title: string; devices: string; detail: string; asOf: string; tone: Tone; pending: boolean };
export type VpnHint = { cached?: CachedVpn | null; timedOut?: boolean; devices?: Device[]; rates?: Partial<Rates> | null };

function clockTime(ms: number): string {
  const d = new Date(ms);
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}

export function vpnAnswer(n: NetworkRecord | null, error: string, where: "home" | "page", hint?: VpnHint): VpnAnswer {
  const words = where === "home" ? HOME : PAGE;
  if (n) {
    const { state, peers_online: on, peers_total: all } = n.vpn;
    return {
      title: words[state.key] ?? words.unknown,
      devices: all ? `${on} of ${all} connected` : "No devices yet",
      detail: state.key === "up" ? "" : state.detail,
      asOf: "",
      tone: state.tone,
      pending: false,
    };
  }
  const c = hint?.cached;
  if (error || hint?.timedOut) {
    return {
      title: "VPN state could not be read",
      devices: c?.total ? `${c.online} of ${c.total} connected` : "",
      detail: error || "No answer after 30 seconds.",
      asOf: c?.at ? `as of ${clockTime(c.at)}` : "",
      tone: "warn",
      pending: false,
    };
  }
  if (c) {
    return {
      title: words[c.key] ?? words.unknown,
      devices: c.total ? `${c.online} of ${c.total} connected` : "No devices yet",
      detail: "",
      asOf: `as of ${clockTime(c.at)}`,
      tone: c.tone,
      pending: true,
    };
  }
  const checking = where === "home" ? "Checking your VPN…" : "Checking the VPN…";
  // A device that is connected now is proof that the VPN is on, so that is said before the full answer is in.
  const known = (on: number, all: number): VpnAnswer =>
    on > 0
      ? { title: words.up, devices: `${on} of ${all} connected`, detail: "", asOf: "", tone: "ok", pending: true }
      : { title: "", devices: `0 of ${all} connected`, detail: checking, asOf: "", tone: "idle", pending: true };
  const peers = (hint?.devices ?? []).filter((d) => d.vpn?.enabled);
  if (peers.length > 0) return known(peers.filter((d) => d.vpn?.online).length, peers.length);
  if (hint?.rates?.total) return known(hint.rates.online ?? 0, hint.rates.total);
  return { title: "", devices: "", detail: checking, asOf: "", tone: "idle", pending: true };
}

/** A device's VPN-only state (independent of SSH check-in state). Keeps online rule as v.online. */
export function vpnPeerState(v: Vpn): { label: string; tone: Tone } {
  if (!v.enabled) return { label: "Turned off", tone: "idle" };
  if (v.online) return { label: "Connected", tone: "ok" };
  if (v.handshake) return { label: "Idle", tone: "idle" };
  return { label: "Never connected", tone: "idle" };
}

/** Seen phrase for a VPN peer without calling an old handshake "Connected". */
export function vpnSeenText(v: Vpn): string {
  if (!v.handshake) return "Never connected";
  return v.online ? `Connected ${ago(v.handshake)}` : `Seen ${ago(v.handshake)}`;
}
