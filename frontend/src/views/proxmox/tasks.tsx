// Proxmox tasks: the newest ones on a node or guest, one log that follows the chosen task, and
// the running or failed background work of a host.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { ago } from "../../format";
import type { BgJob } from "../../types";
import { usePveHostJobs, type PveTask, type PveTaskLog } from "./data";
import { moveRows } from "./menu";
import { Nothing, State } from "./bits";
import { failText } from "../../crash";

const TASK_WORD: Record<string, string> = {
  qmstart: "Start VM", qmstop: "Stop VM", qmshutdown: "Shut down VM", qmreboot: "Restart VM",
  qmsnapshot: "Snapshot VM", qmrollback: "Roll VM back", vzstart: "Start container",
  vzstop: "Stop container", vzshutdown: "Shut down container", vzsnapshot: "Snapshot container",
  vzdump: "Back up", vzsuspend: "Suspend VM", qmresume: "Resume VM", vzmigrate: "Move container",
  qmmigrate: "Move VM", startall: "Start all", stopall: "Stop all",
};

function taskWord(type: string): string {
  return TASK_WORD[type] ?? (type || "Task");
}

export function JobPanel({ jobs, onTasks }: { jobs: BgJob[]; onTasks?: () => void }) {
  const running = jobs.filter((j) => j.state === "running");
  const failed = jobs.filter((j) => j.state === "failed").slice(-3);
  if (!running.length && !failed.length) return null;
  return (
    <section class="px-jobs" aria-label="Proxmox work" aria-live="polite">
      <div class="px-jobhead">
        <h2 class="ph-section">Work</h2>
        {onTasks && <button type="button" class="dk-link" onClick={onTasks}>Tasks</button>}
      </div>
      {running.map((j) => (
        <p key={j.id} class="px-job">
          <strong>{j.label}</strong> <span class="dk-muted">{j.detail || "Running…"}</span>
        </p>
      ))}
      {failed.map((j) => (
        <p key={j.id} class="px-job">
          <strong>{j.label}</strong> <span class="dk-err">{j.detail || "It failed."}</span>
          {onTasks && <button type="button" class="dk-link" onClick={onTasks}>Look at Tasks</button>}
        </p>
      ))}
    </section>
  );
}

function TaskLog({ hostId, node, upid }: { hostId: string; node: string; upid: string }) {
  const [data, setData] = useState<PveTaskLog | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let stop = false;
    let timer = 0;
    async function get() {
      try {
        const r = await read<PveTaskLog>("proxmox.task_log", { host_id: hostId, node, upid });
        if (stop) return;
        setData(r);
        setError("");
        if (r.running) timer = window.setTimeout(() => void get(), 2000);
      } catch (e) {
        if (!stop) setError(failText(e));
      }
    }
    setData(null);
    setError("");
    void get();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [hostId, node, upid]);
  return (
    <section class="px-section" aria-label="Task log">
      <h2 class="ph-section">Log</h2>
      {error && <p class="dk-err" role="alert">{error}</p>}
      {!data && !error && <p class="dk-muted" role="status">Reading the task log…</p>}
      {data && (
        <p class="dk-muted">
          {data.running ? "Running. The log refreshes by itself." : `Finished${data.status ? `: ${data.status}` : ""}.`}
        </p>
      )}
      {data && <pre class="px-log">{data.lines.join("\n") || "The task has written nothing."}</pre>}
    </section>
  );
}

export function TasksScreen({ hostId, node, vmid }: { hostId: string; node: string; vmid?: number }) {
  const [tasks, setTasks] = useState<PveTask[] | null>(null);
  const [error, setError] = useState("");
  const [n, setN] = useState(0);
  const [picked, setPicked] = useState("");
  usePveHostJobs(hostId, () => setN((x) => x + 1));
  useEffect(() => {
    let stop = false;
    if (!hostId || !node) return;
    setTasks(null);
    setError("");
    const input: Record<string, string | number> = { host_id: hostId, node };
    if (vmid) input.vmid = vmid;
    read<{ tasks: PveTask[] }>("proxmox.tasks", input).then(
      (r) => !stop && setTasks(r.tasks),
      (e) => !stop && setError(failText(e)),
    );
    return () => {
      stop = true;
    };
  }, [hostId, node, vmid, n]);
  const current = tasks?.find((t) => t.upid === picked) ?? tasks?.[0];
  return (
    <div class="px-stack">
      {!hostId || !node ? (
        <p class="dk-muted">Wait for the Proxmox host to answer, then try again.</p>
      ) : (
        <div class="px-stack">
          <div class="px-head">
            {tasks && <span class="dk-muted">{tasks.length} newest</span>}
          </div>
          {error && <p class="dk-err" role="alert">{error}</p>}
          {!tasks && !error && <p class="dk-muted" role="status">Reading tasks…</p>}
          {tasks && tasks.length === 0 && (
            <Nothing title="No tasks yet">Tasks from this Proxmox host appear here when Proxmox runs something.</Nothing>
          )}
          {tasks && tasks.length > 0 && (
            <table class="px-table" onKeyDown={moveRows}>
              <thead>
                <tr><th>Task</th><th>Guest</th><th>User</th><th>Started</th><th>State</th></tr>
              </thead>
              <tbody>
                {tasks.map((t) => {
                  const running = !t.endtime;
                  const on = current?.upid === t.upid;
                  return (
                    <tr
                      key={t.upid}
                      data-row
                      class={on ? "on" : ""}
                      tabIndex={on ? 0 : -1}
                      aria-selected={on}
                      onClick={() => setPicked(t.upid)}
                      onFocus={() => setPicked(t.upid)}
                    >
                      <td title={t.type}>{taskWord(t.type)}</td>
                      <td data-label="Guest">{t.id || "—"}</td>
                      <td class="px-cut" data-label="User">{t.user || "Proxmox"}</td>
                      <td data-label="Started">{t.starttime ? ago(t.starttime) : "—"}</td>
                      <td data-label="State"><State tone={running ? "wait" : t.status === "OK" ? "ok" : "bad"}>{running ? "Running" : t.status || "Done"}</State></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
          {tasks && tasks.length > 0 && <p class="dk-muted">Choose a task to read its log. The log follows the task while it runs.</p>}
          {current && <TaskLog hostId={hostId} node={node} upid={current.upid} />}
        </div>
      )}
    </div>
  );
}
