// The device record from core/devices.py (devices.list, devices.get and "device" events).
export type Tone = "ok" | "warn" | "bad" | "wait" | "idle";
export type State = { key: string; label: string; tone: Tone; since: number; detail: string };
export type Metric = { value: number; label: string; tone: Tone; mount?: string };
export type Vpn = { name: string; ip: string; enabled: boolean; online: boolean; handshake: number; endpoint: string };
export type Updates = { checked: number; ok: boolean; pending: number; security: number; reboot: boolean };
export type Device = {
  id: string;
  name: string;
  kind: "server" | "vpn";
  type: string; // phone, tablet, laptop, desktop, server, router, tv, other
  managed: boolean;
  this_server: boolean;
  host_id: string;
  host_name: string; // the managed server's own name: name may be a display name
  address: string;
  vpn: Vpn | null;
  state: State;
  metrics: { cpu: Metric; mem: Metric; disk: Metric; load: Metric } | null;
  facts: { os?: string; vcpus?: number; ram_total?: number; sampled?: number; last_good?: number };
  updates: Updates | null;
};

export function isWindowsPc(d: Device): boolean {
  return d.managed && /windows/i.test(d.facts.os || "");
}

/** Where a machine's files open: a Windows PC through its app, a server with the key OpsDesk manages it with. */
export function filesPlace(d: Device): { kind: "app" | "sftp"; cid: string; prefix: string } | null {
  if (!d.managed || d.this_server) return null;
  if (isWindowsPc(d)) return d.vpn ? { kind: "app", cid: d.vpn.name, prefix: "" } : null;
  return d.host_id ? { kind: "sftp", cid: d.host_id, prefix: "/" } : null;
}
export const filesHref = (p: { kind: string; cid: string }) => `/app/files/${p.kind}/${encodeURIComponent(p.cid)}`;

// Attention items and headline from core/attention.py (attention.list and stream events).
export type Severity = "critical" | "warning" | "info";
export type AttentionTarget =
  | { kind: "device"; id: string; url: string }
  | { kind: "page"; url: string };
export type AttentionItem = {
  id: string;
  severity: Severity;
  tone: Tone;
  title: string;
  detail: string;
  subject: string;
  since: number;
  target: AttentionTarget;
  dismissible: boolean;
  dismissed: boolean;
};
export type AttentionHeadline = { tone: Tone; count: number; title: string; detail: string };

// Live aggregate rates from the stream's "rates" (and "hello") tiles payload (bytes/s).
export type Rates = { up: number; down: number; online: number; total: number };

// The network record from core/network_view.py (network.summary and "network" events): one state per part.
export type NetVpn = {
  state: State;
  unit: string;
  interface: string;
  port: number | null;
  peers_online: number;
  peers_total: number;
  up_since: number;
  defaults: {
    split: { endpoint: string; allowed: string };
    full: { endpoint: string; allowed: string };
    keepalive: string;
    dns: string[];
  };
};
export type DnsPreset = { id: string; label: string; url: string; domains: number };
export type DnsRecord = { domain: string; answer: string; kind: string; source: string };
export type NetDns = {
  state: State;
  service: { installed: boolean; running: boolean; answering: boolean; vpn_ip: string; detail: string };
  blocking: {
    enabled: boolean;
    nightly: boolean;
    paused_until: number;
    lists: string[];
    presets: DnsPreset[];
    allow: string[];
    domains_blocked: number;
    lists_updated: number;
    lists_error: string;
    queries_today: number;
    blocked_today: number;
    blocked_pct_today: number;
  };
  upstreams: string[];
  internal: {
    enabled: boolean;
    ready: boolean;
    zone: string;
    zones: string[]; // every domain, the main one first
    records: DnsRecord[];
    drift_add: number;
    drift_remove: number;
  };
  clients: {
    dns: string[];
    uses_internal: boolean;
    needs_update: number;
    full: { name: string; dns: string[]; needs_update: boolean }[];
    split: { name: string; dns: string[] }[];
  };
  resolver: { via_local: boolean; nameservers: string[]; detail: string };
};
export type NetLan = {
  state: State;
  available: boolean; // the server has a private network at all
  lan_access: boolean;
  subnet: string;
  default_subnet: string;
  detected: { device: string; ip: string };
  vpn_subnet: string;
  client_to_client: boolean;
  c2c_source: string;
  c2c_adoptable: boolean;
  split_clients: { name: string; has_lan: boolean; allowed: string; managed: boolean; here: boolean }[];
};
export type NetworkRecord = {
  id: "network";
  vpn: NetVpn;
  dns: NetDns;
  lan: NetLan;
  services: { state: State; counts: Record<string, number> };
};
// One service check (network.services and "service" events).
export type Service = {
  id: string;
  name: string;
  target: string;
  port: number;
  kind: string;
  kind_label: string;
  expected: number;
  external: boolean;
  path: string;
  text: string;
  insecure: boolean;
  record: string;
  server: string;
  answer: string;
  link: string;
  section: string;
  icon: string;
  state: State;
  checked: number;
  ms: number;
  uptime_pct: number | null;
  /** One letter per hour of the last day: u up, s slow, p away for a part, d down, - not measured. */
  hours: string;
  cert_end: number;
};

// One row of the activity timeline (timeline.feed): an event, an update run or a logged action. The
// server decides the label, kind, tone, category and device.
export type TimelineEvent = {
  id: number | string;
  ts: number;
  type: string;
  client: string | null;
  detail: string;
  label: string;
  kind: "actions" | "alerts" | "changes";
  category: string;
  tone: string;
  device: string;
  device_name: string;
  who?: string;
  ip?: string;
  run_id?: number;
  has_log?: boolean;
};
export type TimelineFilter = { kind?: string; category?: string; device?: string; since_hours?: number; search?: string; limit?: number };
export type TimelineData = {
  events: TimelineEvent[];
  total: number;
  alerts: number;
  categories: { key: string; label: string; count: number; quiet: boolean }[];
  devices: { id: string; name: string }[];
};
// A long-running job as a keyed record ("job" stream events).
export type Job = {
  id: string;
  kind: string;
  label: string;
  status: string;
  running: boolean;
  report_id: string;
  started: number;
  note: string;
  tool_calls: number;
  input_tokens: number;
  output_tokens: number;
  steps: { name: string; ok: boolean }[];
};

// The alerts record from core/alerts_view.py (alerts.view and "alerts" events).
export type RulesForm = Record<string, string>;
export type AlertHost = {
  id: string;
  device: string;
  name: string;
  rules: RulesForm;
  overrides: string[];
  paused_until: number;
  pause_reason: string;
};
export type AlertsRecord = {
  id: "alerts";
  state: State;
  destinations: {
    push: { enabled: boolean; devices: { id: string; name: string; added: number }[] };
    webhook: { enabled: boolean; has_url: boolean; url_host: string };
    ntfy: { enabled: boolean; server: string; topic: string; has_token: boolean };
    smtp: {
      enabled: boolean;
      host: string;
      port: string | number;
      security: string;
      user: string;
      has_password: boolean;
      from_name: string;
      from_addr: string;
      to: string;
    };
  };
  events: Record<string, boolean | { enabled: boolean; client?: string; minutes?: number | string; threshold_mb?: number | string }>;
  event_catalog: { key: string; group: string; label: string }[];
  open: { id: string; title: string; text: string; since: number; snoozed: number; acked: boolean }[];
  cooldown_secs: number;
  clients: string[];
  last_delivery: { ts: number; results: { destination: string; ok: boolean; detail: string }[] } | null;
  fleet_rules: RulesForm;
  retention: { raw_hours: number; hourly_days: number };
  storage: { db_bytes: number; samples: number; hourly: number; hosts: number; oldest_sample: number };
  hosts: AlertHost[];
  overrides: AlertHost[];
};
// Settings (core/settings_view.py) and jobs (core/jobs.py).
export type SettingsPart = { id: string; label: string; path: string; state: State };
export type SettingsRecord = { id: "settings"; parts: SettingsPart[] };
export type BgJob = {
  id: string;
  kind: string;
  label: string;
  state: "running" | "done" | "failed";
  started: number;
  finished: number;
  detail: string;
};
export type CertificatePart = {
  state: State;
  present: boolean;
  subject: string | null;
  issuer: string | null;
  not_after: number;
  zone: string | null;
  email: string | null;
  has_token: boolean;
  last_renew: { at?: number; ok?: boolean; detail?: string } | null;
  error: string | null;
  token_error: string | null;
};
