// The home map record from home.map, the names for what a device is, and the floors the picture draws.
import type { Floor, Thing } from "../../../src/scene";
import type { Device, State } from "../../../src/types";

export type Node = {
  id: string; name: string; named: boolean; label: string; own_name: string; type: string; role: string; guest_of: string;
  ip: string; mac: string; vendor: string; private: boolean; known: boolean; online: boolean; first_seen: number;
  last_seen: number; device: string; vpn: "" | "on" | "off"; can_wake: boolean;
};
export type Net = {
  id: string; cidr: string; gateway: string; enabled: boolean; own: boolean; via: string[]; looker: string;
  looked: number; error: string; learning_until: number; nodes: Node[];
};
export type Away = {
  id: string; name: string; type: string; server: boolean; here: boolean; state: State; online: boolean;
  last_seen: number; address: string;
};
export type HomeMap = { nets: Net[]; away: Away[]; looking: boolean };

export type Act = {
  busy: boolean;
  error: string;
  note: string;
  run: <T>(fn: () => Promise<T>, done?: (r: T) => string) => Promise<T | undefined>;
  clear: () => void;
};

export const KINDS: [string, string][] = [
  ["phone", "Phone"], ["tablet", "Tablet"], ["laptop", "Laptop"], ["desktop", "Desktop"], ["server", "Server"],
  ["router", "Router or access point"], ["tv", "TV"], ["printer", "Printer"], ["camera", "Camera"],
  ["speaker", "Speaker"], ["console", "Game console"], ["smart", "Smart home"], ["other", "Something else"],
];

// Things without a network card worth waking: a "Wake" button there would only ever fail.
export const NO_WAKE = ["phone", "tablet", "smart", "speaker", "camera", "router", "printer"];

export const kindName = (type: string): string => KINDS.find(([k]) => k === type)?.[1] ?? "Something else";
export const plural = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;
export const awayKey = (id: string): string => `away:${id}`;
export const canWake = (n: Node): boolean => !n.online && n.can_wake && !NO_WAKE.includes(n.type);
export const canForget = (n: Node): boolean => !n.online && !n.role;

/** A date near enough to now keeps the weekday and the time; an old one gets its date. */
export const clock = (t: number): string => {
  const near = Math.abs(Date.now() / 1000 - t) < 6 * 86400;
  return new Date(t * 1000).toLocaleString([], near ? { weekday: "short", hour: "2-digit", minute: "2-digit" } : { day: "numeric", month: "short", year: "numeric" });
};

/** A managed server as a tower in the picture, the same shape the web map gives it. */
function towerOf(dev: Device): Thing {
  return {
    id: dev.id, name: dev.name, tone: dev.state.tone, on: !["down", "waiting"].includes(dev.state.key),
    tower: true, hub: dev.this_server, load: dev.metrics?.cpu?.value, mem: dev.metrics?.mem?.value,
  };
}

/** Each network a floor, its devices as things; then everything that is only on the VPN. */
export function floorsFor(d: HomeMap, devices: Device[]): Floor[] {
  const server = (id: string) => devices.find((x) => x.id === id && (x.host_id || x.this_server));
  const floors: Floor[] = d.nets.filter((n) => n.nodes.length).map((net) => ({
    key: net.id,
    label: net.own ? "At home" : `Behind ${net.via.join(" and ")}`,
    things: net.nodes.map((n): Thing => {
      const t = server(n.device);
      const tower = t ? towerOf(t) : null;
      return {
        id: n.id, name: n.name, on: n.online, type: n.type, fresh: !n.known,
        tone: tower ? tower.tone : n.online ? "ok" : "idle",
        tower: !!tower, hub: tower?.hub, load: tower?.load, mem: tower?.mem,
      };
    }),
  }));
  const away = d.away.map((a): Thing => {
    const t = a.server ? server(a.id) : undefined;
    const tower = t ? towerOf(t) : null;
    return {
      id: awayKey(a.id), name: a.name, on: a.online, type: a.type, tone: a.state.tone,
      tower: !!tower, hub: tower?.hub, load: tower?.load, mem: tower?.mem,
    };
  });
  return [...floors, { key: "away", label: floors.length ? "Elsewhere" : "On your VPN", things: away }];
}
