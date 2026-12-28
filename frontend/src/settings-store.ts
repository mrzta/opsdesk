// Settings and jobs: the live `settings` record (one state per part) and `job` records for
// long-running work, on the one stream (store.ts). Part pages load their own data from
// /api/v1 and reload it when the settings record or a job changes.
import { useEffect, useState } from "preact/hooks";
import { read } from "./api";
import { onHello, onStream, start } from "./store";
import { hostJobs as jobs, loadDeviceJobs } from "./device-store";
import type { BgJob as Job, SettingsRecord } from "./types";
import { failText } from "./crash";

let settings: SettingsRecord | null = null;
let settingsError = "";
let version = 0; // bumps on any settings or job change: part pages reload on it
const jobStates = new Map<string, string>();
const listeners = new Set<() => void>();
let wired = false;

function emit() {
  version++;
  for (const l of listeners) l();
}

let settingsAsked = 0;
let settingsGot = 0;

export async function loadSettings() {
  const turn = ++settingsAsked;
  try {
    const res = await read<{ settings: SettingsRecord }>("settings.summary");
    if (turn < settingsGot) return;
    settingsGot = turn;
    settings = res.settings;
    settingsError = "";
  } catch (e) {
    if (turn < settingsGot) return;
    settingsError = failText(e);
  }
  emit();
}

export async function loadJobs() {
  try {
    await loadDeviceJobs();
  } catch {
    // jobs are optional on every page
  }
  emit();
}

function wire() {
  if (wired) return;
  wired = true;
  onStream("settings", (d) => {
    settings = d as SettingsRecord;
    settingsGot = ++settingsAsked;
    settingsError = "";
    emit();
  });
  onStream("job", (d) => {
    const j = d as Job;
    jobs.set(j.id, j);
    if (jobStates.get(j.id) !== j.state) {
      jobStates.set(j.id, j.state);
      version++; // started or ended: the parts are read again; progress is only shown
    }
    for (const l of listeners) l();
  });
  onStream("job_removed", (d) => {
    const id = (d as { id: string }).id;
    jobs.delete(id);
    jobStates.delete(id);
    emit();
  });
  onHello(() => {
    void loadSettings();
    void loadJobs();
  });
  start();
  void loadSettings();
  void loadJobs();
}

export function useSettings() {
  const [, force] = useState(0);
  useEffect(() => {
    const l = () => force((n) => n + 1);
    listeners.add(l);
    wire();
    return () => void listeners.delete(l);
  }, []);
  return { settings, error: settingsError, jobs: [...jobs.values()], version };
}

/** One part's data from /api/v1, reloaded whenever the settings record or a job changes. */
export function usePart<T>(op: string) {
  const { version: v, jobs: js } = useSettings();
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState("");
  const [n, setN] = useState(0);
  useEffect(() => {
    let stop = false;
    read<{ part: T }>(op).then(
      (r) => !stop && (setData(r.part), setError("")),
      (e) => !stop && setError(failText(e)),
    );
    return () => void (stop = true);
  }, [op, v, n]);
  return { data, error, jobs: js, reload: () => setN((x) => x + 1) };
}
