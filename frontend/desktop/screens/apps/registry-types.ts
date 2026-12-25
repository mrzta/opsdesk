// Shapes of the registry operations (registry.connections, registry.conn, registry.repo).
export type SafeConn = {
  id: string;
  kind: string;
  kind_label: string;
  name: string;
  username: string;
  url: string;
  endpoint: string;
  has_token: boolean;
  pull_prefix: string;
};
export type TagRow = {
  name: string;
  size: number;
  pushed: string;
  pulled: string;
  digest: string;
  archs: string[];
  same_image: string[];
};
export type RepoRow = {
  name: string;
  private: boolean;
  pulls: number;
  updated: string;
  description: string;
  tags: TagRow[];
  tags_error?: string;
  size: number;
};
export type ConnView = {
  conn: SafeConn;
  repos: RepoRow[];
  error: string;
  can_create: boolean;
  can_update: boolean;
  shared_deletes: boolean;
  totals: { repos: number; tags: number; size: number };
};
export type RepoInfo = { name: string; private: boolean; pulls: number; updated: string; description: string };
export type RepoView = {
  conn: SafeConn;
  repo: string;
  info: RepoInfo;
  tags: TagRow[];
  error: string;
  plan: TagRow[] | null;
  keep: string;
  can_update: boolean;
  shared_deletes: boolean;
};
export type RegPlace = { kind: "index" } | { kind: "conn"; cid: string } | { kind: "repo"; cid: string; repo: string };
