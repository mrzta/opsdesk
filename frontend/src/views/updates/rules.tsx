// Rules: servers grouped by their update policy: what installs, when, restart or not, first or rest wave.
// "Change" opens that server's row with its policy unfolded. Shown under the schedule.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import type { Device } from "../../types";
import { Skeleton } from "../../ui";
import { PanelError } from "../dash/bits";
import { errMessage } from "../network/common";
import { type PolicyRow, plural, serverHref } from "./common";

const DAYS: Record<string, string> = { mon: "Monday", tue: "Tuesday", wed: "Wednesday", thu: "Thursday", fri: "Friday", sat: "Saturday", sun: "Sunday" };

function installs(p: PolicyRow): string {
  if (p.updates_owner === "host") return "The server updates itself; OpsDesk does not install here.";
  if (p.os_updates === "off") return "Nothing installs by itself. You install when you say so.";
  const when = `${p.window.start || "03:00"} to ${p.window.end || "05:00"}`;
  return `${p.os_updates === "security" ? "Security updates" : "All updates"} install by themselves, ${when}.`;
}

function restart(p: PolicyRow): string {
  if (p.updates_owner === "host" || p.os_updates === "off") return "Restarts are up to you.";
  if (p.auto_reboot === "never") return "No automatic restart.";
  if (p.auto_reboot === "window") return "Restarts in the window, if needed.";
  if (p.auto_reboot.startsWith("weekday:")) return `Restarts on ${DAYS[p.auto_reboot.slice(8)] ?? p.auto_reboot.slice(8)}, if needed.`;
  return "No automatic restart.";
}

const CONTAINERS: Record<string, string> = { auto: "Containers update by themselves.", notify: "Containers: you are told about new images.", manual: "Containers update when you say so.", off: "Containers are left alone." };

export function RulesTab({ servers }: { servers: Device[] }) {
  const [rows, setRows] = useState<PolicyRow[] | null>(null);
  const [error, setError] = useState("");
  const load = () => read<{ hosts: PolicyRow[] }>("patching.policies_fleet").then((r) => (setRows(r.hosts), setError("")), (e) => setError(errMessage(e)));
  useEffect(() => void load(), []);
  if (error) return <PanelError what="Rules" message={error} retry={() => void load()} />;
  if (!rows) return <Skeleton />;
  const groups = new Map<string, PolicyRow[]>();
  for (const r of rows) {
    const k = r.updates_owner === "host" ? "host" : r.policy_id || r.policy_name;
    groups.set(k, [...(groups.get(k) ?? []), r]);
  }
  const deviceOf = (hostId: string) => servers.find((d) => d.host_id === hostId);
  if (!rows.length) return <section class="pn"><p class="s err inline">No managed servers yet.</p></section>;
  return (
    <>
      {[...groups.values()].map((g) => {
        const p = g[0];
        const own = p.updates_owner === "host";
        return (
          <section class="pn" key={own ? "host" : p.policy_id || p.policy_name} aria-label={own ? "Updated by the server itself" : p.policy_name}>
            <div class="pn-h">
              <h2 class="ph-section">{own ? "Updated by the server itself" : p.policy_name}</h2>
              <span class="s">{plural(g.length, "server")}</span>
            </div>
            <div class="pb">
              <ul class="up-list">
                <li>{installs(p)}</li>
                <li>{restart(p)}</li>
                {!own && <li>{CONTAINERS[p.stacks_mode] ?? ""}</li>}
              </ul>
            </div>
            <ul class="rows">
              {g.map((r) => {
                const d = deviceOf(r.host_id);
                return (
                  <li key={r.host_id}>
                    <span class="two">
                      <strong>{r.host_name}</strong>
                      <small>{r.kind === "remote" ? (r.wave === "canary" ? "In Update all: first" : "In Update all: with the rest") : "This server"}</small>
                    </span>
                    {d && <a class="bt" href={serverHref(d.id, true)} aria-label={`Change the rule for ${r.host_name}`}>Change</a>}
                  </li>
                );
              })}
            </ul>
          </section>
        );
      })}
    </>
  );
}
