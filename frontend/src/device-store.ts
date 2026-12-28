// Live device-page state wired to the one stream (store.ts): per-host live metrics payloads
// (processes, services), per-client live rates, and detail reloads on reconnect or device changes.
import { useEffect, useState } from "preact/hooks";
import { read } from "./api";
import { onHello, onStream, start } from "./store";
import type { BgJob } from "./types";
import { failText } from "./crash";

export type ServiceRow = { name: string; state: string; tone: "ok" | "bad" | "idle"; word: string };
export type ProcessRow = { name: string; cpu: number; mem: number; app?: string }; // app: its Docker container
export type HostAlertRow = {
  key: string;
  title: string;
  acked: boolean;
  acked_by: string;
  opened_at: number;
  pending: boolean;
  wait_secs: number;
};
export type DiskRow = { mount: string; device: string; used: number; total: number; pct: number };
export type Drive = {
  dev: string;
  model: string;
  size: number;
  kind: "HDD" | "SSD" | "NVMe" | "virtual";
  tone: "ok" | "warn" | "bad" | "unknown";
  problems: string[];
  temp?: number | null;
  hours?: number | null;
  life?: number;
  asleep?: boolean;
  note?: string;
};
export type Pool = { name: string; type: string; detail: string; tone: "ok" | "warn" | "bad" };
export type Drives = { tool: boolean; drives: Drive[]; pools: Pool[] };
export type DeviceHealth = {
  drives: Drives | null;
  drives_at: number;
  sampled: number;
  ok: boolean;
  windows?: {
    edition?: string;
    version?: string;
    app_version?: string;
    user?: string;
    is_admin?: boolean;
    restart_pending?: boolean;
  };
  services: ServiceRow[];
  processes: ProcessRow[];
  alerts: HostAlertRow[];
  disks: DiskRow[];
  load: { one: number; five: number; fifteen: number };
  mem: { used: number; total: number; pct: number };
  protection?: { dns: boolean; kill: boolean } | null; // the Windows app's own VPN
};
export type DeviceVpn = {
  name: string;
  display_name: string;
  ip: string;
  ip6: string;
  enabled: boolean;
  created: number;
  handshake: number;
  rx: number;
  tx: number;
  endpoint: string;
  endpoint_host: string;
  place: string;
  place_label: string;
  tunnel: "full" | "split";
  tunnel_guessed: boolean;
  device_type: string;
  device_types: { key: string; label: string }[];
  note: string;
  owner: string;
  expiry: { state: "none" | "active" | "expired"; expires_at: number; expired_at: number; label: string };
  lan_global: boolean;
  lan_access: boolean;
  can_set_lan: boolean;
  lan_exists: boolean; // the server has a private network at all
  on_lan: boolean; // this device connects from it
  profile_available: boolean;
  managed: boolean; // a server OpsDesk manages: its routes are changed there directly
  dns: { state: string; label: string; servers: string[]; queries: number; blocked: number };
  usage: {
    month_label: string;
    month_rx: number;
    month_tx: number;
    month_total: number;
    cap_bytes: number;
    cap_gib: string;
  };
  invite: { state: string; active: boolean; created: number; expires: number; used_at: number; used_ip: string } | null;
};
export type PatchPkg = {
  name: string;
  current?: string;
  new?: string;
  security?: boolean;
  risks?: { key: string; label: string; reason: string }[];
};
export type PatchStack = {
  path: string;
  name: string;
  updates: string;
  newer: boolean;
  locked: string;
  protected: boolean;
  images: { name: string; update_available: boolean; checked_at: number }[];
};
export type PatchRun = {
  id: number;
  ts: number;
  kind: string;
  action: string;
  result: string;
  duration_secs: number;
  summary: string;
  log_excerpt: string;
};
export type PveSnap = {
  id: number;
  name: string;
  created: number;
  expires: number;
  state: string;
  vmstate: boolean;
  detail: string;
};
export type DeviceUpdates = {
  host: {
    id: string;
    name: string;
    kind: string;
    address: string;
    ssh_user: string;
    wave: string;
    policy_id: string;
    updates_owner: string;
  };
  checked: number;
  ok: boolean;
  error: string;
  stale: boolean;
  hostinfo: {
    os: string;
    os_version: string;
    kernel_running: string;
    kernel_installed_newest: string;
    booted_at: number;
    python: { system: string; latest: string };
  };
  debt: { since?: number; days?: number } | null;
  compliance: { status: string; why: string; sla_days: number | null; last_applied: number; last_source: string };
  pending: { total: number; security: number; packages: PatchPkg[]; removals: { name: string }[] };
  reboot: { required: boolean; since: number; packages: string[] };
  reboot_watch: { id: number; issued_at: number; deadline: number } | null;
  policy: {
    name?: string;
    os_updates?: string;
    window?: { start?: string; end?: string };
    auto_reboot?: string;
    excluded_packages?: string[];
    stacks?: {
      mode?: string;
      rollback?: boolean;
      interval_hours?: number;
      root?: string;
      protected?: string[];
      per_stack?: Record<string, string>;
    };
    notify?: {
      mode?: string;
      topic?: string;
      summary?: boolean;
      security_stale_days?: number;
      reboot_stale_days?: number;
      reboot_debt_days?: number;
    };
  };
  all_policies: { id: string; name: string; is_default: boolean }[];
  next_run: number;
  last_auto: { finished_at?: number; result?: string; packages_changed?: number };
  engine_excluded: string[];
  handmade: { present: boolean; files: string[]; os: boolean; docker: boolean };
  stacks: PatchStack[];
  holds: { name: string; permanent: boolean }[];
  runs: PatchRun[];
  freeze: { id?: number; start?: number; end?: number; reason?: string } | null;
  pve: {
    link: {
      pve_host_id: string;
      pve_host_name: string;
      node: string;
      kind: string;
      vmid: number;
      guest_name: string;
      confirmed: boolean;
      how: string;
      snapshot_on: boolean;
      vmstate: boolean;
      soak_days: number;
    } | null;
    choices: { value: string; label: string }[];
    will_snapshot: boolean;
    reason: string;
    snaps: PveSnap[];
  };
};
export type MountRow = {
  id: string;
  role: "shares" | "mounts";
  source_host_id: string;
  source_name: string;
  source_device_id: string;
  source_path: string;
  dest_host_id: string;
  dest_name: string;
  dest_device_id: string;
  dest_path: string;
  protocol: string;
  access: string;
  owner_user: string;
  owner_uid: number | null;
  owner_gid: number | null;
  permanent: boolean;
  boot_only_vpn: boolean;
  state: string;
  state_detail: string;
  created: number;
  checked_at: number;
  fstab: string;
  source_lines: string[];
  source_steps: string[];
  dest_steps: string[];
  has_firewall: boolean;
};
export type DeviceShares = {
  mounts: MountRow[];
  hosts: { id: string; name: string; kind: string; address: string; device_id: string }[];
};
export type DeviceDetail = {
  device: import("./types").Device;
  health: DeviceHealth | null;
  vpn: DeviceVpn | null;
  updates: DeviceUpdates | null;
  shares: DeviceShares | null;
  time: number;
  windows_updates?: import("./views/updates/overview-types").OvServer | null;
};

export type LiveMetricsPayload = {
  cpu?: number;
  mem?: { used?: number; total?: number; pct?: number };
  load?: { one?: number; five?: number; fifteen?: number };
  services?: { name?: string; state?: string }[];
  processes?: { name?: string; cpu?: number; mem?: number; app?: string }[];
  disk?: { mounts?: DiskRow[]; root?: DiskRow };
};

const liveMetrics = new Map<string, { ts: number; payload: LiveMetricsPayload }>();
const clientRates = new Map<string, [number, number]>(); // client name -> [up, down] bytes/s
export const hostJobs = new Map<string, BgJob>();
const versions = new Map<string, number>(); // per device, from its own changes
let jobVersion = 0; // a job started or ended: progress alone changes no device
const jobStates = new Map<string, string>(); // job id -> last seen state
const lastDetail = new Map<string, DeviceDetail>(); // shown at once when a page is opened again
const listeners = new Map<() => void, string[]>(); // who shows what: "rates", "jobs", "metrics:<host>", "device:<id>"
let wired = false;

function emit(changed: string) {
  for (const [l, uses] of listeners) if (uses.includes(changed)) l();
}

let deviceJobsSeq = 0;
let deviceJobsDirty: Map<string, BgJob | null> | null = null;

export async function loadDeviceJobs() {
  const seq = ++deviceJobsSeq;
  const pending = new Map<string, BgJob | null>();
  deviceJobsDirty = pending;
  try {
    const res = await read<{ jobs: BgJob[] }>("jobs.list");
    if (seq !== deviceJobsSeq) return;
    hostJobs.clear();
    jobStates.clear();
    for (const j of res.jobs) {
      hostJobs.set(j.id, j);
      jobStates.set(j.id, j.state);
    }
    for (const [id, j] of pending) {
      if (j === null) {
        hostJobs.delete(id);
        jobStates.delete(id);
      } else {
        hostJobs.set(id, j);
        jobStates.set(id, j.state);
      }
    }
    if (deviceJobsDirty === pending) deviceJobsDirty = null;
    emit("jobs");
  } catch {
    if (deviceJobsDirty === pending) deviceJobsDirty = null;
    // optional live job overlay
  }
}

function wire() {
  if (wired) return;
  wired = true;
  onStream("metrics", (d) => {
    const m = d as { host?: string; payload?: LiveMetricsPayload };
    if (m.host && m.payload) {
      liveMetrics.set(m.host, { ts: Date.now(), payload: m.payload });
      emit(`metrics:${m.host}`);
    }
  });
  onStream("rates", (d) => {
    const r = d as { d?: Record<string, [number, number]> };
    if (r.d) {
      const next = r.d;
      const changed = new Set<string>();
      for (const k of clientRates.keys()) {
        if (!(k in next)) {
          clientRates.delete(k);
          changed.add(k);
        }
      }
      for (const [k, v] of Object.entries(next)) {
        const prev = clientRates.get(k);
        if (!prev || prev[0] !== v[0] || prev[1] !== v[1]) {
          clientRates.set(k, v);
          changed.add(k);
        }
      }
      if (changed.size) {
        emit("rates");
        for (const k of changed) emit(`rate:${k}`);
      }
    }
  });
  onStream("device", (d) => {
    const id = (d as { id?: string })?.id;
    if (id) {
      versions.set(id, (versions.get(id) ?? 0) + 1);
      emit(`device:${id}`);
    }
  });
  onStream("job", (d) => {
    const j = d as BgJob;
    if (j?.id) {
      deviceJobsDirty?.set(j.id, j);
      hostJobs.set(j.id, j);
      if (jobStates.get(j.id) !== j.state) {
        jobStates.set(j.id, j.state);
        jobVersion++;
      }
      emit("jobs");
    }
  });
  onStream("job_removed", (d) => {
    const id = (d as { id?: string })?.id;
    if (id) {
      deviceJobsDirty?.set(id, null);
      hostJobs.delete(id);
      if (jobStates.delete(id)) jobVersion++;
      emit("jobs");
    }
  });
  onStream("device_removed", (d) => {
    const id = (d as { id?: string })?.id ?? "";
    lastDetail.delete(id);
    versions.delete(id);
    liveMetrics.delete(id);
  });
  onHello(() => {
    jobVersion++; // the connection was away: read again
    void loadDeviceJobs();
    emit("jobs");
  });
  start();
  void loadDeviceJobs();
}

function useSub(uses: string) {
  const [, force] = useState(0);
  useEffect(() => {
    const l = () => force((n) => n + 1);
    listeners.set(l, uses.split(" "));
    wire();
    return () => void listeners.delete(l);
  }, [uses]);
}

export function useLiveMetrics(hostId: string) {
  useSub(`metrics:${hostId}`);
  return hostId ? liveMetrics.get(hostId) ?? null : null;
}

export function useClientRate(name: string): [number, number] | null {
  useSub(name ? `rate:${name}` : "rates");
  return name ? clientRates.get(name) ?? null : null;
}

export function useHostJobs(hostId: string): BgJob[] {
  useSub("jobs");
  if (!hostId) return [];
  const suffix = `:${hostId}`;
  return [...hostJobs.values()].filter((j) => j.id.endsWith(suffix));
}

export function useMountJobs(): BgJob[] {
  useSub("jobs");
  return [...hostJobs.values()].filter((j) => j.kind === "mount");
}

export function useDeviceDetail(id: string) {
  useSub(`jobs device:${id}`);
  const [detail, setDetail] = useState<{ id: string; data: DeviceDetail } | null>(null);
  const [error, setError] = useState("");
  const [n, setN] = useState(0);
  const changed = versions.get(id) ?? 0;
  useEffect(() => {
    setError("");
  }, [id]);
  useEffect(() => {
    let stop = false;
    // Several changes often arrive together: one read for all of them. The first read is immediate.
    const t = setTimeout(
      () =>
        read<DeviceDetail>("devices.detail", { id }).then(
          (r) => {
            if (!stop) {
              lastDetail.set(id, r);
              setDetail({ id, data: r });
              setError("");
            }
          },
          (e) => !stop && setError(failText(e)),
        ),
      detail?.id === id ? 250 : 0,
    );
    return () => {
      stop = true;
      clearTimeout(t);
    };
  }, [id, changed, jobVersion, n]);
  const data = detail?.id === id ? detail.data : lastDetail.get(id) ?? null;
  return { detail: data, error, reload: () => setN((x) => x + 1) };
}
