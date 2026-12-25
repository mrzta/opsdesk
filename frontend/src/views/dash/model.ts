// The tiles and vitals on the home screen, built from the stores. No fetching here.
import { Box, Cloud, Cpu, FolderOpen, Globe, HardDrive, Home, RefreshCw, Server, Shield, Users } from "lucide-preact";
import type { LucideIcon } from "lucide-preact";
import { ago } from "../../format";
import type { DockerRows, StackRow } from "../../stack-model";
import type { Device, Metric, NetworkRecord, Service, Tone } from "../../types";

export const CHECKS = "Stacks";
export type Group = "VPN" | typeof CHECKS | "Infrastructure";
export const GROUPS: Group[] = ["VPN", CHECKS, "Infrastructure"];

export type Tile = {
  id: string;
  group: Group;
  label: string;
  Icon: LucideIcon;
  href: string;
  tone: Tone;
  status: string;
  badge?: string; // only when it explains why a link might fail off-network
  facts: [string, string][];
  copy?: string; // an address worth copying
};

export function networkTiles(n: NetworkRecord | null): Tile[] {
  if (!n) return [];
  return [
    {
      id: "net-vpn",
      group: "VPN",
      label: "VPN server",
      Icon: Shield,
      href: "/app/network/vpn",
      tone: n.vpn.state.tone,
      status: n.vpn.state.label,
      facts: [
        ["State", n.vpn.state.label],
        ["Interface", n.vpn.interface || "—"],
        ["Port", n.vpn.port ? String(n.vpn.port) : "—"],
        ["Devices online", `${n.vpn.peers_online} of ${n.vpn.peers_total}`],
      ],
    },
    {
      id: "net-dns",
      group: "VPN",
      label: "DNS",
      Icon: Globe,
      href: "/app/network/dns",
      tone: n.dns.state.tone,
      status: n.dns.state.label,
      facts: [
        ["State", n.dns.state.label],
        ["Queries today", n.dns.blocking.queries_today.toLocaleString()],
        ["Blocked today", `${n.dns.blocking.blocked_today.toLocaleString()} (${n.dns.blocking.blocked_pct_today}%)`],
      ],
    },
    {
      id: "net-lan",
      group: "VPN",
      label: "Local network",
      Icon: Home,
      href: "/app/network/vpn/lan",
      tone: n.lan.state.tone,
      status: n.lan.state.label,
      facts: [
        ["State", n.lan.state.label],
        ["LAN subnet", n.lan.subnet],
        ["VPN subnet", n.lan.vpn_subnet],
      ],
    },
  ];
}

/** A tile per stack, its address check folded into it, then the checks that belong to no stack. */
export function stackTiles({ stacks, other }: DockerRows): Tile[] {
  const own: Tile[] = stacks.map((r) => ({
    id: r.key,
    group: CHECKS,
    label: r.name,
    Icon: Box,
    href: `/app/apps/stacks/${encodeURIComponent(r.hostId)}/${encodeURIComponent(r.name)}`,
    tone: r.note ? "bad" : r.state.tone,
    status: r.note || r.state.word,
    facts: [["State", r.note || r.state.word], ["Server", r.hostName]],
  }));
  return [...own, ...checkTiles(other)];
}

function checkTiles(services: Service[]): Tile[] {
  return services.map((s) => ({
    id: `svc-${s.id}`,
    group: CHECKS,
    label: s.name,
    Icon: Cloud,
    href: `/app/apps/checks/${s.id}`,
    tone: s.state.tone,
    status: s.state.label,
    badge: s.external ? undefined : "LAN only",
    copy: `${s.target}${s.port ? `:${s.port}` : ""}`,
    facts: [
      ["State", s.state.label],
      ["Target", `${s.target}${s.port ? `:${s.port}` : ""}`],
      ["Check", s.kind_label],
      ["Response", s.ms ? `${s.ms} ms` : "—"],
      ["Uptime", s.uptime_pct == null ? "—" : `${s.uptime_pct}%`],
      ["Last checked", ago(s.checked)],
    ],
  }));
}

export function storageTiles(): Tile[] {
  return [
    {
      id: "sto-files",
      group: "Infrastructure",
      label: "Files",
      Icon: FolderOpen,
      href: "/app/files",
      tone: "ok",
      status: "Here and on remote stores",
      facts: [["Stores", "Local, SFTP and S3"]],
    },
    {
      id: "sto-docker",
      group: "Infrastructure",
      label: "Registries",
      Icon: Box,
      href: "/app/apps/registries",
      tone: "ok",
      status: "Docker images",
      facts: [["What", "Docker Hub and private registries"]],
    },
  ];
}

export type Vital = {
  key: string;
  label: string;
  value: string;
  sub: string;
  tone: Tone;
  Icon: LucideIcon;
  href: string;
  rows: { name: string; metric: Metric | null; text?: string }[];
};

function fullest(devices: Device[], key: "cpu" | "mem" | "disk"): { d: Device; m: Metric } | null {
  let best: { d: Device; m: Metric } | null = null;
  for (const d of devices) {
    const m = d.metrics?.[key];
    if (m && (!best || m.value > best.m.value)) best = { d, m };
  }
  return best;
}

export function vitals(devices: Device[], { stacks }: DockerRows): Vital[] {
  const servers = devices.filter((d) => d.managed && d.metrics);
  const row = (key: "cpu" | "mem" | "disk") => servers.map((d) => ({ name: d.name, metric: d.metrics![key] }));
  const make = (key: "cpu" | "mem" | "disk", label: string, Icon: LucideIcon, sub: (m: Metric) => string, show = (m: Metric) => m.label): Vital => {
    const top = fullest(servers, key);
    return {
      key,
      label,
      value: top ? show(top.m) : "—",
      sub: top ? `${top.d.name}${sub(top.m)}` : "No server samples yet",
      tone: top ? top.m.tone : "idle",
      Icon,
      href: "/app/devices",
      rows: row(key),
    };
  };
  const managed = devices.filter((d) => d.managed && d.updates);
  const pending = managed.reduce((n, d) => n + (d.updates?.pending ?? 0), 0);
  const behind = managed.filter((d) => d.updates?.pending);
  const security = managed.reduce((n, d) => n + (d.updates?.security ?? 0), 0);
  const failing = stacks.filter((s) => s.state.tone === "bad" || s.note);
  // The states the Docker page's headline counts as running (stacksHeadline).
  const runs = (s: StackRow) => s.state.word === "Running" || s.state.word === "Newer image" || s.state.word === "Slow";
  const notRunning = stacks.filter((s) => !runs(s));
  const rest = (n: number) => (n > 1 ? `, and ${n - 1} more` : "");
  let stacksSub = stacks.length ? "All of them" : "No stacks yet";
  if (failing.length) stacksSub = `${failing[0].name} needs a look${rest(failing.length)}`;
  else if (notRunning.length) {
    const { name, state } = notRunning[0];
    stacksSub = `${name} is ${state.word === "Checking" ? "being checked" : "stopped"}${rest(notRunning.length)}`;
  }
  const peers = devices.filter((d) => d.vpn?.enabled);
  const online = peers.filter((d) => d.vpn?.online).length;
  return [
    make("cpu", "Busiest CPU", Cpu, () => ""),
    make("mem", "Fullest memory", Server, () => ""),
    make("disk", "Least disk space", HardDrive, (m) => `, ${m.label} used`, (m) => `${Math.max(0, 100 - m.value).toFixed(0)}% free`),
    {
      key: "services",
      label: "Stacks running",
      value: stacks.length ? `${stacks.length - notRunning.length} of ${stacks.length}` : "—",
      sub: stacksSub,
      tone: failing.length ? "bad" : stacks.length && !notRunning.length ? "ok" : "idle",
      Icon: Box,
      href: "/app/apps",
      rows: stacks.map((s) => ({ name: s.name, metric: null, text: s.note || s.state.word })),
    },
    {
      key: "updates",
      label: "Updates waiting",
      value: String(pending),
      sub: pending ? `${security ? `${security} security, ` : ""}on ${behind.length} ${behind.length === 1 ? "server" : "servers"}` : "All up to date",
      tone: security ? "bad" : pending ? "warn" : managed.length ? "ok" : "idle",
      Icon: RefreshCw,
      href: "/app/updates",
      rows: behind.map((d) => ({ name: d.name, metric: null, text: `${d.updates!.pending} pending${d.updates!.reboot ? ", reboot needed" : ""}` })),
    },
    {
      key: "online",
      label: "Devices online",
      value: `${online} of ${peers.length}`,
      sub: peers.length ? "over the VPN" : "No devices yet",
      tone: peers.length ? "ok" : "idle",
      Icon: Users,
      href: "/app/devices",
      rows: peers.map((d) => ({ name: d.name, metric: null, text: d.vpn?.online ? "online" : "offline" })),
    },
  ];
}
