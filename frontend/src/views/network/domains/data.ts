// Shared types, labels and plain-English wording for Domains and public DNS records.
import type { Device, DnsRecord, Tone } from "../../../types";

export type CfKey = {
  id: string;
  label: string;
  added: number;
  checked: number;
  status: string;
  readonly: boolean;
  kind: string;
};
export type CfZone = {
  id: string;
  name: string;
  status: string;
  plan: string;
  keys: string[];
  can_edit: boolean | null;
  domains: string[];
};
export type CfProblem = { key: string; label: string; code: string; message: string };
export type CfRecord = {
  id: string;
  type: string;
  name: string;
  content: string;
  ttl: number;
  proxied: boolean;
  proxiable: boolean;
  comment: string | null;
  priority: number | null;
  data: Record<string, unknown> | null;
  modified_on: string;
  warn: string[];
};
export type DomainInfo = {
  zone: string;
  main: boolean;
  devices: boolean;
  names: number;
  has_key: boolean;
  present: boolean;
  self_signed: boolean;
  issuer: string;
  not_after_epoch: number | null;
  last_renew: { ok?: boolean; detail?: string; at?: number };
};
export type DomainsList = { enabled: boolean; domains: DomainInfo[]; time?: number };
export type HistoryChange = { do?: string; type?: string; name?: string; id?: string };
export type HistoryEntry = {
  id: string;
  at: number;
  status: string;
  undone: boolean;
  undo_of?: string;
  changes: HistoryChange[];
};
export type CloudflareChangeResult = {
  id: string;
  zone: CfZone;
  status: string;
  records: CfRecord[];
  changes: HistoryChange[];
};

export const DAY = 86400;
export const PROXY_TYPES = ["A", "AAAA", "CNAME"];
export const EDITABLE_TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "SRV", "CAA", "NS"];
export const TYPE_LABELS: Record<string, string> = {
  A: "A (IPv4 address)",
  AAAA: "AAAA (IPv6 address)",
  CNAME: "CNAME (another name)",
  MX: "MX (mail server)",
  TXT: "TXT (text)",
  SRV: "SRV (service)",
  CAA: "CAA (certificate authority)",
  NS: "NS (name server)",
};

export const WARN_TEXT: Record<string, string> = {
  root: "The domain itself",
  mail: "Your email depends on this",
  ns: "Decides who answers for this name",
  wildcard: "Every name without its own record",
  opsdesk: "OpsDesk or your VPN uses this name",
};

export const isEditable = (type: string) => EDITABLE_TYPES.includes(type.toUpperCase());
export const isProxyType = (type: string) => PROXY_TYPES.includes(type.toUpperCase());

export function relName(fqdn: string, zone: string): string {
  const name = String(fqdn || "").toLowerCase().replace(/\.$/, "");
  const z = String(zone || "").toLowerCase().replace(/\.$/, "");
  if (!z) return name;
  if (name === z) return z;
  if (name.endsWith("." + z)) return name.slice(0, -(z.length + 1));
  return name;
}

/** A name typed as a bare label, a full name, @ or empty becomes a full name in the zone. */
export function fullName(input: string, zone: string): string {
  const z = String(zone || "").toLowerCase().replace(/\.$/, "");
  const value = String(input || "").trim().toLowerCase().replace(/\.$/, "");
  if (!value || value === "@") return z;
  if (value === z || (z && value.endsWith("." + z))) return value;
  return z ? `${value}.${z}` : value;
}

export function displayName(rec: CfRecord, zone: string): string {
  return relName(rec.name, zone);
}

export function recordMainValue(rec: CfRecord): string {
  const type = rec.type.toUpperCase();
  const data = rec.data || {};
  if (type === "SRV") return text(data.target) || rec.content || "";
  if (type === "CAA") {
    const what = text(data.tag);
    const who = text(data.value);
    if (what || who) return [what, who].filter(Boolean).join(" ");
    return rec.content || "";
  }
  return rec.content || "";
}

export function recordNotes(rec: CfRecord): string[] {
  const out: string[] = [];
  const data = rec.data || {};
  if (rec.type.toUpperCase() === "MX" && rec.priority != null) out.push(`Priority ${rec.priority}`);
  if (rec.type.toUpperCase() === "SRV") {
    const bits = [
      data.priority != null ? `Priority ${text(data.priority)}` : "",
      data.weight != null ? `Weight ${text(data.weight)}` : "",
      data.port != null ? `Port ${text(data.port)}` : "",
    ].filter(Boolean);
    if (bits.length) out.push(bits.join(" · "));
  }
  if (rec.comment && rec.comment.trim()) out.push(rec.comment.trim());
  return out;
}

function text(value: unknown): string {
  return value == null ? "" : String(value);
}

export function ttlLabel(ttl: number): string {
  if (ttl === 1) return "Auto";
  if (ttl === 60) return "1 minute";
  if (ttl === 3600) return "1 hour";
  if (ttl === 86400) return "1 day";
  if (ttl > 60 && ttl % 3600 === 0) return `${ttl / 3600} hours`;
  if (ttl > 60 && ttl % 60 === 0) return `${ttl / 60} minutes`;
  return `${ttl} seconds`;
}

export function recordWarns(rec: CfRecord): string[] {
  const list = Array.isArray(rec.warn) ? rec.warn : [];
  return list.map((w) => WARN_TEXT[w] || w);
}

export function deleteRisk(rec: CfRecord, zone: string): string {
  const warns = Array.isArray(rec.warn) ? rec.warn : [];
  const out: string[] = [];
  if (warns.includes("root")) out.push("The domain itself will stop resolving.");
  if (warns.includes("wildcard")) out.push("Every name without its own record will stop resolving.");
  if (warns.includes("mail")) out.push("Email that depends on this name may stop working.");
  if (warns.includes("ns")) out.push("Lookups for this name may not reach who answers for the domain.");
  if (warns.includes("opsdesk")) out.push("OpsDesk or your VPN devices may stop reaching this name.");
  if (!out.length) out.push(`${displayName(rec, zone)} will stop resolving.`);
  return out.join(" ");
}

export function monthsDate(epoch: number): string {
  const d = new Date(epoch * 1000);
  const months = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
  const now = new Date();
  return `${d.getDate()} ${months[d.getMonth()]}${d.getFullYear() !== now.getFullYear() ? ` ${d.getFullYear()}` : ""}`;
}

export function certState(d: DomainInfo): { tone: "ok" | "warn" | "bad" | "idle"; label: string } {
  const left = d.not_after_epoch ? d.not_after_epoch - Date.now() / 1000 : 0;
  if (d.present && !d.self_signed) {
    if (left < 0) return { tone: "bad", label: "Certificate expired" };
    return left < 21 * DAY ? { tone: "warn", label: `Certificate ends in ${Math.ceil(left / DAY)} days` } : { tone: "ok", label: "Certificate valid" };
  }
  if (d.last_renew.ok === false) return { tone: "bad", label: "Certificate failed" };
  return { tone: "idle", label: "No certificate" };
}

export function certListState(d: DomainInfo): { tone: "ok" | "warn" | "bad" | "idle"; label: string } {
  const real = d.present && !d.self_signed;
  const left = d.not_after_epoch ? d.not_after_epoch - Date.now() / 1000 : 0;
  if (real) {
    if (left < 0) return { tone: "bad", label: "Expired" };
    if (left < 21 * DAY) return { tone: "warn", label: `Ends in ${Math.ceil(left / DAY)} days` };
    return { tone: "ok", label: d.not_after_epoch ? `Valid until ${monthsDate(d.not_after_epoch)}` : "Valid" };
  }
  if (d.last_renew.ok === false) return { tone: "bad", label: "Failed" };
  return { tone: "idle", label: "No certificate" };
}

export function zoneState(zone: CfZone): { tone: Tone; label: string } {
  if (zone.can_edit === false) return { tone: "idle", label: "View only" };
  const status = String(zone.status || "").toLowerCase();
  if (status === "active") return { tone: "ok", label: "Active" };
  if (status === "pending") return { tone: "warn", label: "Pending" };
  return { tone: "idle", label: status ? status[0].toUpperCase() + status.slice(1) : "Unknown" };
}

export function internalState(enabled: boolean, ready: boolean): { tone: Tone; label: string } {
  if (!enabled) return { tone: "idle", label: "Off" };
  if (!ready) return { tone: "warn", label: "Not answering" };
  return { tone: "ok", label: "Working" };
}

export function keyStatus(k: CfKey): { tone: Tone; label: string } {
  if (k.status === "ok") return { tone: "ok", label: "Working" };
  const known: Record<string, string> = {
    key_missing: "Missing",
    key_unreadable: "Cannot read",
    key_refused: "Refused",
    rate_limited: "Rate limited",
    refused: "Refused",
    unreachable: "Not reachable",
    reply_cut: "Reply cut off",
    page_limit: "Too many results",
  };
  return { tone: "bad", label: known[k.status] || "Not working" };
}

export function keyReach(k: CfKey, zones: CfZone[]): { list: CfZone[]; names: string; access: string } {
  const list = zones.filter((z) => (z.keys || []).includes(k.id)).sort((a, b) => a.name.localeCompare(b.name));
  const names = list.map((z) => z.name).join(", ");
  const canEdit = !k.readonly && list.some((z) => z.can_edit !== false);
  return { list, names, access: canEdit ? "can edit" : "can only read" };
}

export function keyDomainsLabel(k: CfKey, zones: CfZone[]): string {
  const r = keyReach(k, zones);
  if (!r.names) return k.readonly ? "can only read" : "no domains · can only read";
  return `${r.names} · ${r.access}`;
}

export function ownerZone(name: string, zones: string[]): string {
  const n = String(name || "").toLowerCase().replace(/\.$/, "");
  let best = "";
  for (const z of zones) {
    const zz = String(z || "").toLowerCase().replace(/\.$/, "");
    if (!zz) continue;
    if ((n === zz || n.endsWith("." + zz)) && zz.length > best.length) best = zz;
  }
  return best;
}

export function autoSource(rec: DnsRecord, devices: Device[]): string {
  const label = rec.domain.split(".")[0].toLowerCase();
  if (label === "opsdesk") return "Made by OpsDesk";
  const dev = devices.find((d) => d.kind === "vpn" && d.vpn?.name.toLowerCase() === label)
    || devices.find((d) => d.vpn?.name.toLowerCase() === label || d.name.toLowerCase() === label);
  if (dev) return dev.kind === "vpn" ? `From device ${dev.name}` : `For server ${dev.name}`;
  return "Made automatically for a device or app";
}

export function describeChanges(changes: HistoryChange[], zone: string): string {
  const rows = Array.isArray(changes) ? changes : [];
  if (!rows.length) return "Changed records";
  const verb = (doWhat?: string) => ({ create: "Added", update: "Changed", delete: "Deleted" }[String(doWhat || "")] || "Changed");
  if (rows.length === 1) {
    const r = rows[0];
    const name = r.name ? relName(r.name, zone) : "record";
    return `${verb(r.do)} ${name}`;
  }
  const counts: Record<string, number> = {};
  for (const r of rows) counts[String(r.do || "update")] = (counts[String(r.do || "update")] || 0) + 1;
  const parts = Object.entries(counts).map(([doWhat, n]) => `${verb(doWhat)} ${n} record${n === 1 ? "" : "s"}`);
  return parts.join(" and ");
}

export const TTL_OPTIONS: [number, string][] = [
  [1, "Auto"],
  [60, "1 minute"],
  [300, "5 minutes"],
  [900, "15 minutes"],
  [3600, "1 hour"],
  [21600, "6 hours"],
  [86400, "1 day"],
];

export const strOf = (v: unknown, fallback = "") => (v == null ? fallback : String(v));
export const numberOr = (v: string, fallback: number) => {
  const n = Number(v);
  return v.trim() !== "" && Number.isFinite(n) ? n : fallback;
};

export type RecordFormState = {
  type: string;
  name: string;
  content: string;
  priority: string;
  srvPriority: string;
  srvWeight: string;
  srvPort: string;
  srvTarget: string;
  caaWhat: string;
  caaWho: string;
  proxied: boolean;
  ttl: string;
  comment: string;
};

export function formStart(rec: CfRecord | undefined, zone: string): RecordFormState {
  const type = rec ? rec.type.toUpperCase() : "A";
  const data = rec?.data || {};
  return {
    type,
    name: rec ? relName(rec.name, zone) || zone : "",
    content: type === "SRV" ? strOf(data.target) : type === "CAA" ? strOf(data.value) : rec?.content || "",
    priority: rec?.priority != null ? String(rec.priority) : "10",
    srvPriority: strOf(data.priority, "10"),
    srvWeight: strOf(data.weight, "0"),
    srvPort: strOf(data.port, "80"),
    srvTarget: strOf(data.target),
    caaWhat: strOf(data.tag, "issue"),
    caaWho: strOf(data.value),
    proxied: !!rec?.proxied,
    ttl: String(rec?.ttl ?? 1),
    comment: rec?.comment ?? "",
  };
}

export function recordFormValues(rec: CfRecord): Record<string, string> {
  const t = rec.type.toUpperCase();
  const data = rec.data || {};
  if (t === "SRV") {
    return {
      Priority: strOf(data.priority, "0"),
      Weight: strOf(data.weight, "0"),
      Port: strOf(data.port, "0"),
      Target: strOf(data.target),
    };
  }
  if (t === "CAA") return { What: strOf(data.tag), Who: strOf(data.value) };
  if (t === "MX") return { "Mail server": rec.content || "", Priority: rec.priority != null ? String(rec.priority) : "" };
  if (t === "A" || t === "AAAA") return { Address: rec.content || "" };
  if (t === "TXT") return { Text: rec.content || "" };
  return { "Points to": rec.content || "" };
}

export function withoutWarn(rec: CfRecord): Omit<CfRecord, "warn"> {
  const { warn: _warn, ...before } = rec;
  return before;
}
