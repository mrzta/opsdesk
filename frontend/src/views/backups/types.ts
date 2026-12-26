// Shared types for Backups (matching the core/backup_plans.py contract).

export type PlanKind = "stack" | "folders" | "opsdesk";
export type PlanEvery = "day" | "week";
export type PlanState = "ok" | "running" | "failed" | "late" | "never" | "paused";
export type RunKind = "backup" | "check" | "restore";
export type RunResult = "waiting" | "running" | "ok" | "failed" | "stopped";

export type Place = {
  id: string;
  host_id: string;
  host_name: string;
  path: string;
  free: number;
  size: number;
  used: number;
  seen: number;
  error: string;
  plans: number;
};

export type Run = {
  id: number;
  plan_id: string;
  plan_name: string;
  kind: RunKind;
  started: number;
  ended: number;
  result: RunResult;
  phase: string;
  done: number;
  total: number;
  text: string;
  added: number;
  files: number;
  secs: number;
  stopped_secs: number;
};

export type Plan = {
  id: string;
  name: string;
  kind: PlanKind;
  host_id: string;
  host_name: string;
  stack: string;
  paths: string[];
  exclude: string[];
  stop: boolean;
  place_id: string;
  every: PlanEvery;
  weekday: number; // 0 = Mon
  at: string; // "03:00"
  daily: number;
  weekly: number;
  monthly: number;
  paused: boolean;
  next: number;
  last: Run | null;
  last_ok: number;
  checked: number;
  check_ok: boolean;
  copies: number;
  used: number;
  state: PlanState;
  problem: string;
};

export type UnprotectedStack = {
  host_id: string;
  host_name: string;
  stack: string;
};

export type BackupKeyInfo = {
  made: number;
  saved: boolean;
};

export type BackupView = {
  places: Place[];
  plans: Plan[];
  running: Run[];
  key: BackupKeyInfo;
  unprotected: UnprotectedStack[];
};

export type LookDisk = {
  mount: string;
  fstype: string;
  size: number;
  free: number;
  disk: string[];
};

export type LookStackPath = {
  path: string;
  kind: "compose" | "bind" | "volume";
  name: string;
};

export type LookStack = {
  name: string;
  dir: string;
  files: string[];
  running: number;
  total: number;
  own: boolean;
  paths: LookStackPath[];
};

export type LookResult = {
  stacks: LookStack[];
  disks: LookDisk[];
  tools: boolean;
};

/** A folder worth a backup, found on the server. */
export type Suggested = {
  path: string;
  group: "system" | "docker" | "disk";
  about: string;
  stack: string;
  name: string;
  bytes: number;
  files: number;
  /** Not everything was counted in time. */
  partial: boolean;
  /** A database at work in it: a copy taken meanwhile may not come back. */
  db: string;
  pick: boolean;
  /** Folders in it that are listed on their own, or never copied. */
  leave: string[];
  disk: string[];
  /** The backup that already copies it. */
  plan: string;
};

export type SuggestResult = {
  items: Suggested[];
  remade: string[];
  place_disks: Record<string, string[]>;
};

export type CopyItem = {
  id: string;
  time: number;
  files: number;
  bytes: number;
};

export type CopiesResult = {
  copies: CopyItem[];
  used: number;
};

export type ListEntry = {
  name: string;
  path: string;
  kind: "file" | "folder";
  size: number;
  mtime: number;
};

export type ListResult = {
  entries: ListEntry[];
  more: boolean;
};

export type PlanFormInput = {
  id?: string;
  name: string;
  kind: PlanKind;
  host_id: string;
  stack: string;
  paths: string[];
  exclude: string[];
  stop: boolean;
  place_id: string;
  every: PlanEvery;
  weekday: number;
  at: string;
  daily: number;
  weekly: number;
  monthly: number;
};

export type PlanSaveResult = {
  id: string;
  message: string;
};

export type MessageResult = {
  message: string;
};

export type RestoreResult = {
  run_id: number;
  target: string;
  message: string;
};

export const WEEKDAYS = [
  "Monday",
  "Tuesday",
  "Wednesday",
  "Thursday",
  "Friday",
  "Saturday",
  "Sunday",
] as const;

export const KIND_LABEL: Record<PlanKind, string> = {
  stack: "Docker stack",
  folders: "Folders",
  opsdesk: "OpsDesk itself",
};
