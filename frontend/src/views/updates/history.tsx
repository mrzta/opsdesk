// History: what was installed, restarted or snapshotted on every server, newest first.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { Skeleton } from "../../ui";
import { PanelError } from "../dash/bits";
import { errMessage } from "../network/common";
import { type FleetRun, clock, serverHref } from "./common";
import { useDevices } from "../../store";

const KINDS = ["os", "stacks", "reboot", "snapshot"];

function what(r: FleetRun): string {
  if (r.kind === "os") {
    if (r.action === "security") return "Security updates";
    if (r.action === "chosen") return "Chosen updates";
    return "All updates";
  }
  if (r.kind === "stacks") return "Containers";
  if (r.kind === "reboot") return r.action === "scheduled" ? "Restart scheduled" : r.action === "cancel" ? "Restart cancelled" : "Restart";
  return `Snapshot ${r.action}`;
}

function result(r: FleetRun): { tone: "good" | "bad" | "wait"; word: string } {
  if (r.result === "ok") return { tone: "good", word: "done" };
  if (r.result === "running") return { tone: "wait", word: "running" };
  if (r.result === "pending_reboot") return { tone: "wait", word: "restarting" };
  if (r.result === "rolled_back") return { tone: "bad", word: "rolled back" };
  return { tone: "bad", word: "failed" };
}

function took(s: number): string {
  return s >= 60 ? `${Math.floor(s / 60)} min ${s % 60} s` : `${s} s`;
}

export function HistoryTab() {
  const { devices } = useDevices();
  const [runs, setRuns] = useState<FleetRun[] | null>(null);
  const [error, setError] = useState("");
  const [onlyFailed, setOnlyFailed] = useState(() => new URLSearchParams(location.search).has("failed"));
  const load = () => read<{ runs: FleetRun[] }>("patching.runs_fleet", { limit: 100 }).then((r) => (setRuns(r.runs.filter((x) => KINDS.includes(x.kind))), setError("")), (e) => setError(errMessage(e)));
  useEffect(() => void load(), []);
  if (error) return <PanelError what="History" message={error} retry={() => void load()} />;
  if (!runs) return <Skeleton />;
  const failed = runs.filter((r) => result(r).tone === "bad").length;
  const shown = onlyFailed ? runs.filter((r) => result(r).tone === "bad") : runs;
  const deviceOf = (hostId: string) => devices.find((d) => d.host_id === hostId);
  return (
    <section class="pn" aria-label="What was installed">
      <div class="pn-h">
        <h2 class="ph-section">What was installed</h2>
        <span class="top-r">
          <div class="mseg" role="group" aria-label="Which runs">
            <button type="button" aria-pressed={!onlyFailed} onClick={() => setOnlyFailed(false)}>All</button>
            <button type="button" aria-pressed={onlyFailed} onClick={() => setOnlyFailed(true)}>Failed{failed ? ` (${failed})` : ""}</button>
          </div>
        </span>
      </div>
      {!shown.length ? (
        <p class="s err inline">{onlyFailed ? "Nothing failed lately." : "Nothing has been installed yet."}</p>
      ) : (
        <ul class="rows up-hist">
          {shown.map((r) => {
            const res = result(r);
            const dev = deviceOf(r.host_id);
            return (
              <li key={`${r.host_id}-${r.ts}-${r.kind}-${r.action}`} class={res.tone === "bad" ? "up-fail" : ""}>
                <span class={`up-t ${res.tone === "bad" ? "bad" : res.tone === "good" ? "good" : ""}`}>{res.word}</span>
                <span class="two">
                  <strong>{dev ? <a href={serverHref(dev.id)}>{r.host_name}</a> : r.host_name}</strong>
                  <small class="up-sub">
                    {[what(r), r.summary, r.actor ? `by ${r.actor}` : "", r.duration_secs ? took(r.duration_secs) : ""].filter(Boolean).join(" · ")}
                  </small>
                </span>
                <small class="s">{clock(r.ts)}</small>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
