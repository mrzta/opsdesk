// Step 2: what the server found in the file, and every risk to tick before it may run.
import { ProblemBlock, RiskList } from "./risks";
import type { Found } from "./types";

export function CheckStep({
  name,
  found,
  change,
  ticked,
  onTick,
  checking,
  saving,
  onBack,
  onRecheck,
  onGo,
}: {
  name: string;
  found: Found;
  change: boolean;
  ticked: string[];
  onTick: (next: string[]) => void;
  checking: boolean;
  saving: boolean;
  onBack: () => void;
  onRecheck: () => void;
  onGo: () => void;
}) {
  const blocked = found.problems.length > 0 || (!change && found.exists);
  const allTicked = found.risks.every((r) => ticked.includes(r));
  const canGo = !blocked && allTicked && !saving && !checking;
  return (
    <div class="sk-fields ph-form">
      <p class="dk-muted">Step 2 of 2: what the server found in the file. Nothing has been kept or started yet.</p>

      <div class="sk-field">
        <div class="sk-fieldhead">
          <h2 class="ph-section">Services</h2>
          <span class="dk-muted">
            {found.services.length} · {found.images.length} {found.images.length === 1 ? "image" : "images"}
          </span>
        </div>
        {found.services.length === 0 ? (
          <p class="dk-muted">No services.</p>
        ) : (
          <table class="sk-table">
            <thead>
              <tr>
                <th>Service</th>
                <th>Image</th>
                <th>Ports</th>
              </tr>
            </thead>
            <tbody>
              {found.services.map((s) => (
                <tr key={s.name}>
                  <td class="sk-mono">{s.name}</td>
                  <td data-label="Image" class="sk-mono">{s.image}</td>
                  <td data-label="Ports" class="sk-mono">{s.ports.length ? s.ports.join(", ") : "none"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {found.images.length > 0 && (
        <p class="sk-line">
          <span class="sk-label">Images</span> <code class="sk-mono">{found.images.join(", ")}</code>
        </p>
      )}

      {found.problems.length > 0 && (
        <ProblemBlock title="This cannot start yet: a port it wants is taken." problems={found.problems} />
      )}
      {!change && found.exists && (
        <ProblemBlock title="Choose another name." problems={[`There is already a stack called ${name} on this server.`]} />
      )}

      <h2 class="ph-section">Risks</h2>
      <RiskList risks={found.risks} ticked={ticked} onTick={onTick} />

      <div class="dk-actions">
        <button type="button" class="dk-btn" disabled={saving} onClick={onBack}>
          Back to the file
        </button>
        <button type="button" class="dk-btn" disabled={checking || saving} onClick={onRecheck}>
          {checking ? "Checking…" : "Check again"}
        </button>
        <button type="button" class="dk-btn primary" disabled={!canGo} onClick={onGo}>
          {saving ? (change ? "Saving…" : "Making it…") : change ? "Save changes" : "Make and start"}
        </button>
      </div>
      {change && <p class="sk-hint">If it runs, saving restarts it. A file that fails is put back as the old one.</p>}
    </div>
  );
}
