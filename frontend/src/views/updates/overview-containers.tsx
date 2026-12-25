// Containers: image, running digest → available digest when known, server, automatic or not, last updated.
import { ago } from "../../format";
import { FoldPanel } from "./overview-fold";
import type { OvContainer } from "./overview-types";

function byItself(c: OvContainer): string {
  if (c.updates_by === "auto") return "Yes, automatically";
  if (c.updates_by === "self") return "Yes, it updates itself";
  return c.locked ? `No: ${c.locked}` : "No, by hand";
}

export function ContainersSection({
  containers,
  newerOnly,
  setNewerOnly,
  folded,
}: {
  containers: OvContainer[];
  newerOnly: boolean;
  setNewerOnly: (v: boolean) => void;
  folded: boolean;
}) {
  const shown = newerOnly ? containers.filter((c) => c.newer) : containers;
  const tools = newerOnly ? (
    <span class="top-r">
      <span class="s">Showing newer images only</span>
      <button type="button" class="bt uo-clear" onClick={() => setNewerOnly(false)}>Show all</button>
    </span>
  ) : (
    <span class="s">{containers.length ? `${containers.filter((c) => c.newer).length} with a newer image` : ""}</span>
  );
  const body = !shown.length ? (
    <p class="s err inline">{containers.length ? "No newer images." : "No container stacks found on any server."}</p>
  ) : (
    <div class="uo-table-wrap">
      <table class="uo-table uo-containers">
        <thead>
          <tr>
            <th scope="col">Image</th>
            <th scope="col">Running → available</th>
            <th scope="col">Server</th>
            <th scope="col">Updates by itself</th>
            <th scope="col">Last updated</th>
          </tr>
        </thead>
        <tbody>
          {shown.map((c) => (
            <tr key={`${c.host_id}-${c.path}-${c.image}`}>
              <td data-label="Image"><strong class="mono uo-img">{c.image || "unknown image"}</strong><small>{c.stack}</small></td>
              <td data-label="Running → available" class="mono">
                {c.running || "unknown"}
                {c.newer && (
                  <>
                    {" → "}
                    {c.available || <span class="uo-muted">unknown</span>}
                  </>
                )}
              </td>
              <td data-label="Server">{c.host_name}</td>
              <td data-label="Updates by itself">{byItself(c)}</td>
              <td data-label="Last updated">{c.last_updated ? ago(c.last_updated) : <span class="uo-muted">unknown</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
  return (
    <FoldPanel folded={folded} title={`Containers${shown.length ? ` (${shown.length})` : ""}`} id="uo-containers" tools={tools}>
      {body}
    </FoldPanel>
  );
}
