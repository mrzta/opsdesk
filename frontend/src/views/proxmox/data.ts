// Types, the tiny Proxmox host/job store, API hooks and small helpers for the Proxmox place.
import { useEffect, useRef, useState } from "preact/hooks";
import { read } from "../../api";
import { BASE, decode } from "../../router";
import type { BgJob, Tone } from "../../types";
import { onHello, onStream, start } from "../../store";
import { errMessage } from "../network/common";

export type PveHost = { host_id: string; name: string; version: string; ts: number; guests: number; running: number };
type PveSnapshot = { name: string; snaptime: number; vmstate: boolean; description: string; ours: boolean };
type PveBackupJob = { schedule: string; storage: string; all?: boolean; vmids?: string[]; keep?: string };
export type PveGuestSummary = {
  node: string; kind: string; vmid: number; name: string; status: string;
  device_id: string; host_name: string; this_server: boolean; blockers: string[];
  all_snapshots: PveSnapshot[];
  backup: { last?: number; size?: number; storage?: string; count?: number; notes?: string };
  backup_age_days: number | null; backup_other_guest: boolean; job: PveBackupJob | null;
};
export type PveLiveGuest = {
  node: string; kind: string; vmid: number; name?: string; status: string;
  cpu: number; maxcpu: number; mem: number; maxmem: number; disk: number; maxdisk: number;
  netin: number; netout: number; uptime: number; tags?: string; lock?: string;
};
export type PveStats = {
  nodes?: { node: string; status: string; cpu: number; maxcpu: number; mem: number; maxmem: number; disk: number; maxdisk: number; uptime?: number; loadavg?: string[]; pveversion?: string; cpu_model?: string }[];
  storages?: { node: string; storage: string; type: string; content: string; status: string; used: number; total: number }[];
  guests?: PveLiveGuest[];
  running?: { type: string; id: string; node: string; starttime: number }[];
};
export type PveView = {
  host_id: string; host_name: string; version: string; ts: number; stats: PveStats;
  backup_storages: string[]; backup_jobs: PveBackupJob[]; guests: PveGuestSummary[];
};
type PveDisk = { key: string; volid: string; size: number; storage: string; passthrough: boolean; cdrom: boolean; resizable: boolean };
type PveNet = { key: string; model: string; mac: string; bridge: string; vlan: number; ip: string; gw: string; firewall: boolean };
export type PveGuestDetail = {
  config: Record<string, string | number | boolean>; pending: string[]; ips: string[]; agent: boolean;
  disks: PveDisk[]; nets: PveNet[]; blockers: string[]; snapshots: PveSnapshot[];
  protection: boolean; lock: string; digest: string;
};
export type PveOptions = {
  nextid: number; used_ids: number[]; bridges: string[];
  storages: { storage: string; type: string; content: string[]; used: number; total: number; avail: number }[];
  templates: { volid: string; name: string; size: number }[];
  isos: { volid: string; name: string; size: number }[]; cores: number; memory: number;
};
export type PveContentItem = { volid: string; name: string; size: number; ctime: number; vmid: number; notes: string; protected: boolean };
export type PveBackupItem = PveContentItem & { storage: string };
export type PveAppliance = { template: string; os: string; version: string; headline: string; section: string };
export type PveTask = { upid: string; type: string; id: string; user: string; starttime: number; endtime: number; status: string };
export type PveTaskLog = { lines: string[]; running: boolean; status: string };
export type GuestRef = {
  hostId: string; hostName: string; node: string; kind: string; vmid: number; name: string;
  status: string; thisServer: boolean; blockers: string[]; backupStorages: string[];
  job: PveGuestSummary["job"]; keepHost?: string;
  /** The machine in OpsDesk that is this guest, by name. */
  machine?: string;
};

// ------------------------------------------------------------------ the tiny store
let hosts: PveHost[] | null = null;
let hostsError = "";
let hostsWanted = false;
let wired = false;
const pveJobs = new Map<string, BgJob>();
const listeners = new Set<() => void>();
function emit() { for (const l of listeners) l(); }

async function loadPveHosts() {
  try {
    const r = await read<{ hosts: PveHost[] }>("proxmox.hosts");
    hosts = r.hosts;
    hostsError = "";
  } catch (e) { hostsError = errMessage(e); }
  emit();
}
async function loadPveJobs() {
  try {
    const r = await read<{ jobs: BgJob[] }>("jobs.list");
    pveJobs.clear();
    for (const j of r.jobs) if (j.kind?.startsWith("pve:")) pveJobs.set(j.id, j);
    emit();
  } catch { /* the stream carries the next change */ }
}
function wire() {
  if (wired) return;
  wired = true;
  onStream("job", (d) => {
    const j = d as BgJob;
    if (!j?.kind?.startsWith("pve:")) return;
    const prev = pveJobs.get(j.id)?.state;
    pveJobs.set(j.id, j);
    if (j.state !== "running" && prev !== j.state) void loadPveHosts();
    emit();
  });
  onStream("job_removed", (d) => {
    const id = (d as { id?: string })?.id;
    if (id && pveJobs.delete(id)) emit();
  });
  onHello(() => { void loadPveHosts(); void loadPveJobs(); });
  start();
  void loadPveJobs();
}
function useSub() {
  const [, force] = useState(0);
  useEffect(() => {
    const l = () => force((n) => n + 1);
    listeners.add(l);
    wire();
    if (!hostsWanted) { hostsWanted = true; void loadPveHosts(); }
    return () => void listeners.delete(l);
  }, []);
}
export function usePveHosts() {
  useSub();
  return { hosts, loaded: hosts !== null, error: hostsError, reload: loadPveHosts };
}
/** Jobs of one Proxmox host, and a reload when one of them finishes. */
export function usePveHostJobs(hostId: string, reload: () => void) {
  useSub();
  const jobs = [...pveJobs.values()].filter((j) => hostId && j.kind.startsWith(`pve:${hostId}:`));
  const seen = useRef<Record<string, string>>({});
  const call = useRef(reload);
  call.current = reload;
  const sig = jobs.map((j) => `${j.id}:${j.state}`).join("|");
  useEffect(() => {
    let done = false;
    for (const j of jobs) {
      const prev = seen.current[j.id];
      seen.current[j.id] = j.state;
      if (prev === "running" && j.state !== "running") done = true;
    }
    if (done) call.current();
  }, [sig, hostId]);
  return jobs;
}

// ------------------------------------------------------------------ API hooks
function usePveView(hostId: string) {
  const [view, setView] = useState<PveView | null>(null);
  const [error, setError] = useState("");
  const last = useRef("");
  const seq = useRef(0);
  const mounted = useRef(true);
  useEffect(() => () => { mounted.current = false; }, []);
  async function load() {
    if (!hostId) return;
    const turn = ++seq.current;
    try {
      const r = await read<PveView>("proxmox.view", { host_id: hostId });
      if (mounted.current && turn === seq.current) {
        setView(r);
        setError("");
      }
    } catch (e) {
      if (mounted.current && turn === seq.current) setError(errMessage(e));
    }
  }
  useEffect(() => {
    if (!hostId) { seq.current++; setView(null); setError(""); return; }
    if (last.current !== hostId) { last.current = hostId; setView(null); setError(""); }
    void load();
  }, [hostId]);
  return { view, error, reload: load };
}

function usePveStats(hostId: string) {
  const [stats, setStats] = useState<PveStats | null>(null);
  const [error, setError] = useState("");
  const last = useRef("");
  const seq = useRef(0);
  const inFlight = useRef(false);
  const mounted = useRef(true);
  useEffect(() => () => { mounted.current = false; }, []);
  async function get(timed = false) {
    if (!hostId || (timed && inFlight.current)) return;
    inFlight.current = true;
    const turn = ++seq.current;
    try {
      const r = await read<{ stats: PveStats }>("proxmox.stats", { host_id: hostId });
      if (mounted.current && turn === seq.current) {
        setStats(r.stats);
        setError("");
      }
    } catch (e) {
      if (mounted.current && turn === seq.current) setError(errMessage(e));
    } finally {
      inFlight.current = false;
    }
  }
  useEffect(() => {
    if (!hostId) { seq.current++; setStats(null); setError(""); return; }
    if (last.current !== hostId) { last.current = hostId; setStats(null); setError(""); }
    void get();
    const timer = setInterval(() => {
      if (!document.hidden) void get(true);
    }, 10000);
    return () => { seq.current++; clearInterval(timer); };
  }, [hostId]);
  return { stats, error, refresh: () => void get() };
}

export function usePveOptions(hostId: string, node: string) {
  const [options, setOptions] = useState<PveOptions | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let stop = false;
    setOptions(null);
    setError("");
    if (!hostId || !node) return;
    read<{ options: PveOptions }>("proxmox.options", { host_id: hostId, node }).then(
      (r) => !stop && setOptions(r.options),
      (e) => !stop && setError(errMessage(e)),
    );
    return () => void (stop = true);
  }, [hostId, node]);
  return { options, error };
}

// ------------------------------------------------------------------ helpers
const enc = encodeURIComponent;
export function kindWord(kind: string) { return kind === "qemu" ? "VM" : "Container"; }
export function guestName(g: { name?: string; kind: string; vmid: number }) { return g.name?.trim() || `${kindWord(g.kind)} ${g.vmid}`; }
export function guestType(g: { kind: string; vmid: number }) { return `${kindWord(g.kind)} ${g.vmid}`; }
export function statusWord(status: string) { return status === "running" ? "Running" : status === "suspended" ? "Suspended" : "Stopped"; }
export function statusTone(status: string): Tone { return status === "running" ? "ok" : status === "suspended" ? "wait" : "idle"; }
export function backupWhen(g: PveGuestSummary) {
  if (!g.backup?.last) return "Never";
  const days = g.backup_age_days;
  if (days == null || days <= 0) return "Today";
  return days === 1 ? "1 day ago" : `${days} days ago`;
}
export function pctTone(pct: number): Tone { return pct >= 90 ? "bad" : pct >= 80 ? "warn" : "ok"; }
export function storageWithMostFree(options: PveOptions, content: string) {
  const rows = options.storages.filter((s) => s.content.includes(content));
  const pool = rows.length ? rows : options.storages;
  return [...pool].sort((a, b) => (b.avail || b.total - b.used) - (a.avail || a.total - a.used))[0]?.storage ?? "";
}
export function storageFor(options: PveOptions, content: string) {
  return options.storages.filter((s) => s.content.includes(content));
}
export function nextNumber(options: PveOptions) {
  let n = options.nextid || 100;
  const used = new Set(options.used_ids || []);
  while (used.has(n)) n += 1;
  return n;
}
export function contentKindLabel(c: string) {
  const map: Record<string, string> = { backup: "Backups", iso: "System images", vztmpl: "Container templates", images: "Disk images", rootdir: "Container disks", snippets: "Script snippets" };
  return map[c] ?? c;
}
export function storageTypeLabel(t: string) {
  const map: Record<string, string> = { dir: "Folder storage", lvm: "LVM storage", lvmthin: "Thin LVM storage", zfspool: "ZFS storage", zfs: "ZFS storage", btrfs: "Btrfs storage", rbd: "Ceph storage", pbs: "Proxmox Backup Server", nfs: "Network folder (NFS)", cifs: "Network folder (SMB)", glusterfs: "Gluster storage" };
  return map[t] ?? (t || "Storage");
}
export function backupKind(volid: string, name = "") {
  return /vzdump-qemu|qemu-/i.test(`${volid} ${name}`) ? "qemu" : "lxc";
}
export function isStaleError(message: string) {
  return /digest|modified|changed somewhere|out of date|stale/i.test(message);
}
export function pendingLabel(key: string) {
  const map: Record<string, string> = { cores: "cores", memory: "memory", balloon: "minimum memory", swap: "swap", onboot: "start with the server", protection: "deletion protection", description: "description", tags: "tags", cdrom: "CD drive" };
  if (key.startsWith("net")) return "network";
  return map[key] ?? key;
}

export type Part = "guests" | "storage" | "tasks";
type GuestKey = { hostId: string; kind: string; vmid: number; tab: string };
type Place = { part: Part; guest: GuestKey | null };

export type HostData = {
  hosts: PveHost[] | null;
  hostsLoaded: boolean;
  hostsError: string;
  reloadHosts: () => void;
  view: PveView | null;
  viewError: string;
  reloadView: () => Promise<void>;
  stats: PveStats | null;
  statsError: string;
  refreshStats: () => void;
  jobs: BgJob[];
  node: string;
};

export type GuestRow = PveGuestSummary & { live?: PveLiveGuest; status: string };

/** The web page's address scheme: guests, storage, tasks, or one guest with a tab. */
export function parsePath(path: string): Place {
  const rest = path.split("?")[0].slice("/devices/proxmox".length).split("/").filter(Boolean).map(decode);
  if (rest.length === 1 && (rest[0] === "storage" || rest[0] === "tasks")) return { part: rest[0], guest: null };
  if (rest.length >= 3 && (rest[1] === "qemu" || rest[1] === "lxc") && /^\d+$/.test(rest[2])) {
    return { part: "guests", guest: { hostId: rest[0], kind: rest[1], vmid: Number(rest[2]), tab: rest[3] ?? "" } };
  }
  return { part: "guests", guest: null };
}

export function hostPath(hostId: string, part: Part = "guests"): string {
  return `/devices/proxmox${part === "guests" ? "" : `/${part}`}${hostId ? `?host=${enc(hostId)}` : ""}`;
}

export function guestPath(hostId: string, kind: string, vmid: number, tab = "", keepHost = ""): string {
  return `/devices/proxmox/${enc(hostId)}/${kind}/${vmid}${tab ? `/${tab}` : ""}${keepHost ? `?host=${enc(keepHost)}` : ""}`;
}

/** Move the selection in the address without adding a step to Back for every row passed. */
export function show(path: string) {
  history.replaceState(history.state, "", BASE + path);
  dispatchEvent(new PopStateEvent("popstate"));
}


export function pickHost(hosts: PveHost[] | null, wanted: string): PveHost | undefined {
  return hosts?.find((h) => h.host_id === wanted) ?? hosts?.[0];
}

export function keepHostOf(selected: PveHost | null | undefined, hosts: PveHost[] | null, wanted: string): string {
  return selected && ((hosts?.length ?? 0) > 1 || wanted === selected.host_id) ? selected.host_id : "";
}

export function nodeOf(stats: PveStats | null, view: PveView | null): string {
  return stats?.nodes?.[0]?.node || view?.guests?.[0]?.node || view?.stats?.nodes?.[0]?.node || "";
}

/** Every host's guest list for the tree; read again when the hosts' listings or a selection change. */
export function useHostViews(hosts: PveHost[] | null, gen: number): Record<string, PveView> {
  const [views, setViews] = useState<Record<string, PveView>>({});
  const key = (hosts ?? []).map((h) => `${h.host_id}:${h.ts}`).join("|");
  useEffect(() => {
    let stop = false;
    if (!hosts?.length) {
      setViews({});
      return;
    }
    void Promise.all(
      hosts.map(async (h) => {
        try {
          return [h.host_id, await read<PveView>("proxmox.view", { host_id: h.host_id })] as const;
        } catch {
          return null; // the right pane shows the error for the host that is open
        }
      }),
    ).then((rows) => {
      if (stop) return;
      const out: Record<string, PveView> = {};
      for (const r of rows) if (r) out[r[0]] = r[1];
      setViews(out);
    });
    return () => {
      stop = true;
    };
    // The hosts' ts tells when a listing changed; gen is for what a job does not report.
  }, [key, gen]);
  return views;
}

/** The open host: its record, stored view, live figures and running jobs, all reloaded on `gen`. */
export function useHostData(hostId: string, gen: number): HostData {
  const hosts = usePveHosts();
  const view = usePveView(hostId);
  const stats = usePveStats(hostId);
  const jobs = usePveHostJobs(hostId, () => {
    void view.reload();
    stats.refresh();
  });
  const seen = useRef(gen);
  useEffect(() => {
    if (seen.current === gen) return;
    seen.current = gen;
    void view.reload();
    stats.refresh();
    void hosts.reload();
  }, [gen]);
  return {
    hosts: hosts.hosts, hostsLoaded: hosts.loaded, hostsError: hosts.error, reloadHosts: hosts.reload,
    view: view.view, viewError: view.error, reloadView: view.reload,
    stats: stats.stats, statsError: stats.error, refreshStats: stats.refresh,
    jobs, node: nodeOf(stats.stats, view.view),
  };
}

export function guestRefOf(hostId: string, hostName: string, node: string, g: PveGuestSummary, status: string, backupStorages: string[], keepHost?: string): GuestRef {
  return {
    hostId, hostName, node, kind: g.kind, vmid: g.vmid, name: guestName(g), status,
    thisServer: g.this_server, blockers: g.blockers || [], backupStorages, job: g.job, keepHost, machine: g.host_name,
  };
}

export function liveFor(stats: PveStats | null, kind: string, vmid: number, node: string): PveLiveGuest | undefined {
  return stats?.guests?.find((x) => x.kind === kind && x.vmid === vmid && (!node || x.node === node));
}

/** The stored guests with the live figures merged in, as the web page's table does. */
export function summariesWithLive(view: PveView | null, stats: PveStats | null): GuestRow[] {
  const liveBy = new Map<string, PveLiveGuest>();
  for (const x of stats?.guests ?? []) liveBy.set(`${x.node}/${x.kind}/${x.vmid}`, x);
  return (view?.guests ?? []).map((g) => {
    const live = liveBy.get(`${g.node}/${g.kind}/${g.vmid}`);
    return { ...g, live, status: live?.status || g.status };
  });
}

/** Proxmox returns some flags as true, 1, "1", "on" or "yes". */
export function truthy(v: unknown): boolean {
  return v === true || v === 1 || v === "1" || v === "true" || v === "on" || v === "yes";
}

/** Running first, then by name: what is on belongs at the top. */
export function sortGuests<T extends { status: string; name?: string; vmid: number }>(rows: T[]): T[] {
  const rank = (s: string) => (s === "running" ? 0 : s === "suspended" ? 1 : 2);
  return [...rows].sort(
    (a, b) => rank(a.status) - rank(b.status) || (a.name || "").localeCompare(b.name || "", undefined, { sensitivity: "base" }) || a.vmid - b.vmid,
  );
}

