// S3 data types and shared connection helpers.

export type ConnRow = { id: string; name: string; endpoint: string; demo: boolean };
export type BucketRow = { name: string; created: string; versioning: string; rules: number };
export type KeyRow = { access_key: string; name: string; description: string; enabled: boolean };
export type S3ConnView = { conn: ConnRow & { has_credentials: boolean }; buckets: BucketRow[]; keys: KeyRow[]; error: string; keys_error: string };
export type ObjRow = { key: string; size: number; modified: string };
export type Listing = { folders: string[]; objects: ObjRow[]; next: string };
export type RuleRow = { id: string; enabled: boolean; prefix: string; expire_days: number; noncurrent_days: number; abort_days: number };
export type S3BucketView = {
  conn: ConnRow & { has_credentials: boolean };
  bucket: string;
  tab: string;
  prefix: string;
  error: string;
  listing: Listing | null;
  crumbs: { name: string; prefix: string }[];
  rules: RuleRow[];
  versioning: string;
  usage: [number, number, boolean] | null;
};
export type CreatedKey = {
  name: string;
  buckets: string[];
  read_only: boolean;
  creds: { access_key: string; secret_key: string };
};
export type VersionRow = { key: string; version_id: string; last_modified: string; size: number; etag: string; is_latest: boolean; delete_marker: boolean };

export const enc = encodeURIComponent;
export const base = "/app/files/s3";

export function bucketHref(cid: string, bucket: string, query: Record<string, string> = {}): string {
  const q = new URLSearchParams(query).toString();
  return `${base}/${enc(cid)}/b/${enc(bucket)}${q ? `?${q}` : ""}`;
}

export function s3Date(text: string): string {
  if (!text) return "";
  const d = new Date(text);
  return Number.isNaN(d.getTime()) ? text.slice(0, 10) : d.toLocaleString();
}

export function versioningLabel(v: string): string {
  return v === "Enabled" ? "on" : v === "Suspended" ? "paused" : "off";
}

