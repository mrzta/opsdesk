// The four "everything else" cards: machines, stacks, VPN and names, certificates.
import { Boxes, Server, Shield, ShieldCheck } from "lucide-preact";
import type { ComponentChildren } from "preact";
import { useDocker } from "../src/docker-data";
import { usePart } from "../src/settings-store";
import { stacksHeadline, type StackRow } from "../src/stack-model";
import { serverNow, useDevices, useNetwork } from "../src/store";
import type { CertificatePart, Device, NetworkRecord, State, Tone } from "../src/types";

type Card = { key: string; title: string; detail: string; tone: Tone; icon: ComponentChildren; error?: boolean };

const RANK: Record<string, number> = { bad: 3, warn: 2, wait: 1, idle: 1, ok: 0 };

function worst(states: State[]): State | null {
  let found: State | null = null;
  for (const state of states) {
    if (!found || (RANK[state.tone] ?? 0) > (RANK[found.tone] ?? 0)) found = state;
  }
  return found;
}

function machines(devices: Device[], loaded: boolean, error: string): Card {
  const icon = <Server size={20} aria-hidden="true" />;
  if (error) return { key: "machines", title: "Machines", detail: error, tone: "warn", icon, error: true };
  if (!loaded) return { key: "machines", title: "Machines", detail: "Loading…", tone: "idle", icon };
  const total = devices.length;
  const bad = devices.filter((d) => d.state.tone === "bad").length;
  const warn = devices.filter((d) => d.state.tone === "warn").length;
  const ok = devices.filter((d) => d.state.tone === "ok").length;
  const look = bad + warn;
  const tone: Tone = bad ? "bad" : warn ? "warn" : total && ok ? "ok" : "idle";
  const detail = !total ? "None yet" : look ? `${look} ${look === 1 ? "needs" : "need"} a look` : `${ok} of ${total} online`;
  return { key: "machines", title: `${total} ${total === 1 ? "machine" : "machines"}`, detail, tone, icon };
}

function stacks(rows: StackRow[], loading: boolean, error: string): Card {
  const icon = <Boxes size={20} aria-hidden="true" />;
  if (loading) return { key: "apps", title: "Stacks", detail: "Loading…", tone: "idle", icon };
  if (error && !rows.length) return { key: "apps", title: "Stacks", detail: error, tone: "warn", icon, error: true };
  const total = rows.length;
  const bad = rows.some((r) => r.state.tone === "bad" || r.note);
  const tone: Tone = bad ? "bad" : rows.some((r) => r.state.tone === "warn") ? "warn" : total ? "ok" : "idle";
  return { key: "apps", title: `${total} ${total === 1 ? "stack" : "stacks"}`, detail: total ? stacksHeadline(rows) : "None yet", tone, icon };
}

function network(net: NetworkRecord | null, error: string): Card {
  const icon = <Shield size={20} aria-hidden="true" />;
  if (error) return { key: "network", title: "VPN", detail: error, tone: "warn", icon, error: true };
  if (!net) return { key: "network", title: "VPN", detail: "Loading…", tone: "idle", icon };
  const state = worst([net.vpn.state, net.dns.state]);
  if (!state) return { key: "network", title: "VPN", detail: "None yet", tone: "idle", icon };
  return {
    key: "network",
    title: "VPN",
    detail: state.tone === "ok" ? "Working normally" : state.label,
    tone: state.tone,
    icon,
  };
}

function certificates(part: CertificatePart | null, error: string): Card {
  const icon = <ShieldCheck size={20} aria-hidden="true" />;
  if (error) return { key: "cert", title: "Certificates", detail: error, tone: "warn", icon, error: true };
  if (!part) return { key: "cert", title: "Certificates", detail: "Loading…", tone: "idle", icon };
  let detail = part.state.label;
  if (part.state.tone === "ok" && part.present && part.not_after > 0) {
    const days = Math.max(0, Math.ceil((part.not_after - serverNow()) / 86400));
    detail = `Next renewal in ${days} ${days === 1 ? "day" : "days"}`;
  }
  return { key: "cert", title: "Certificates", detail, tone: part.state.tone, icon };
}

export function useCards(): Card[] {
  const { devices, loaded: devLoaded, error: devError } = useDevices();
  const docker = useDocker();
  const { network: net, error: netError } = useNetwork();
  const { data: cert, error: certError } = usePart<CertificatePart>("settings.certificate");
  return [
    machines(devices, devLoaded, devError),
    stacks(docker.stacks, docker.loading, docker.errors[0] ?? ""),
    network(net, netError),
    certificates(cert, certError),
  ];
}
