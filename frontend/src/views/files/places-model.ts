// What Files can open, for the two tabs and the folder list: machines (this one, the managed ones and
// saved SFTP servers) and cloud storage. Only data the interface already reads.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { failText } from "../../crash";
import { useDevices, useNetwork } from "../../store";
import { type Device, filesHref, filesPlace, isWindowsPc } from "../../types";
import { CHANGED } from "./connect";

export type SftpConn = { id: string; name: string; host: string; port: number; username: string; root_path: string };
export type S3Store = { id: string; name: string; endpoint: string };

export type Machine = {
  key: string;
  name: string;
  what: string;
  windows: boolean;
  place: ReturnType<typeof filesPlace>; // null for this machine, whose files are the local ones
  href: string; // "" when it can't be opened now
  why: string; // ... and then why
  state: { text: string; tone: string } | null; // only when something is wrong
  free: { text: string; tone: string } | null;
  sftp: SftpConn[]; // saved connections that reach this same machine
};

export const sftpRoot = (c: SftpConn) => `${c.root_path.replace(/\/+$/, "")}/`;
export const sftpOpen = (c: SftpConn) => `/app/files/sftp/${encodeURIComponent(c.id)}?path=${encodeURIComponent(c.root_path || "/")}`;

/** A saved list (SFTP servers or cloud stores), read again when one is added or forgotten. */
export function useSaved<T>(op: "sftp.connections" | "s3.connections") {
  const [data, setData] = useState<T[] | null>(null);
  const [error, setError] = useState("");
  const [nonce, setNonce] = useState(0);
  useEffect(() => {
    let live = true;
    setError("");
    read<{ connections: T[] }>(op).then(
      (r) => live && setData(r.connections),
      (e) => live && setError(failText(e)),
    );
    return () => {
      live = false;
    };
  }, [nonce]);
  const retry = () => setNonce((n) => n + 1);
  useEffect(() => {
    addEventListener(CHANGED, retry);
    return () => removeEventListener(CHANGED, retry);
  }, []);
  return { data, error, retry };
}

const plain = (host: string) => host.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");

export function endpointHost(endpoint: string): string {
  try {
    return plain(new URL(endpoint.includes("://") ? endpoint : `https://${endpoint}`).hostname);
  } catch {
    return "";
  }
}

function freeOf(d: Device): Machine["free"] {
  const disk = d.metrics?.disk;
  if (!disk) return null;
  const left = Math.max(0, Math.round(100 - disk.value));
  const where = disk.mount && disk.mount !== "/" && !/^[a-z]:/i.test(disk.mount) ? ` on ${disk.mount}` : "";
  const full = disk.tone === "warn" || disk.tone === "bad";
  return { text: `${full ? "Nearly full: " : ""}${left}% free${where}`, tone: full ? disk.tone : "" };
}

function stateOf(d: Device): Machine["state"] {
  if (d.state.key === "not_connected") return { text: "Offline", tone: "warn" };
  if (d.state.key === "down") return { text: d.state.label, tone: d.state.tone }; // other warnings are on the machine's own page
  if (!d.this_server && d.vpn && !d.vpn.online && d.state.tone !== "ok") return { text: "Offline", tone: "warn" };
  return null;
}

/** Why a machine's files can't be opened now, or "". */
function closed(d: Device): string {
  if (!filesPlace(d)) return "needs the OpsDesk VPN";
  if (d.state.key === "not_connected") return d.state.detail || "The PC is off or signed out";
  if (d.state.key === "down") return d.state.detail || "The last check could not reach it";
  return "";
}

/** The machines, and the saved SFTP servers that are none of them as far as anyone can tell. */
export function useMachines(sftp: SftpConn[] | null) {
  const { devices, loaded, error } = useDevices();
  const { network } = useNetwork();
  const records = network?.dns.internal.records ?? [];

  // Every address and name that certainly means one device: its own, and internal names pointing there.
  const hostsOf = (of: Device[]) => {
    const own = of.flatMap((d) => [d.address, d.vpn?.ip ?? ""]).map(plain).filter(Boolean);
    return [...own, ...records.filter((r) => own.includes(plain(r.answer))).map((r) => plain(r.domain))];
  };

  // The machine OpsDesk runs on can be two records (built in, and added over SSH): one row for both.
  const here = devices.filter((d) => d.this_server);
  const self = here.find((d) => d.host_id !== "local") ?? here[0];
  const others = devices.filter((d) => d.managed && !d.this_server);
  const hosts: { key: string; hosts: string[] }[] = [];

  const first: Machine = {
    key: "local",
    name: self?.name || "This server",
    what: "OpsDesk runs here",
    windows: false,
    place: null,
    href: "/app/files/local",
    why: "",
    state: self ? stateOf(self) : null,
    free: self ? freeOf(self) : null,
    sftp: [],
  };
  hosts.push({ key: first.key, hosts: hostsOf(here) });

  const rest = [...others.filter(isWindowsPc), ...others.filter((d) => !isWindowsPc(d))].map((d): Machine => {
    const place = filesPlace(d);
    const why = closed(d);
    hosts.push({ key: d.id, hosts: hostsOf([d]) });
    return {
      key: d.id,
      name: d.name,
      what: isWindowsPc(d) ? "Windows PC" : "Server",
      windows: isWindowsPc(d),
      place,
      href: place && !why ? filesHref(place) : "",
      why,
      state: stateOf(d),
      free: freeOf(d),
      sftp: [],
    };
  });
  const machines = [first, ...rest];

  /** The one machine a host name or address means; none when unknown or when two would fit. */
  const at = (host: string): Machine | undefined => {
    const fits = hosts.filter((h) => h.hosts.includes(plain(host)));
    return fits.length === 1 ? machines.find((m) => m.key === fits[0].key) : undefined;
  };

  const servers: SftpConn[] = [];
  for (const c of sftp ?? []) {
    const m = at(c.host);
    if (m) m.sftp.push(c);
    else servers.push(c);
  }
  return { machines, servers, at, loaded, error };
}
