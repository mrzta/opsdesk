// One stack's page: its state and actions, then its containers, the names in its env file and its file.
import { AcceptRisks, TwoFactor, UpNote } from "./risks";
import { stackState, toneOf, type StackDetail } from "./types";
import type { StackActions } from "./use-stack-actions";
import { saveText } from "../apps/common";

export function StackPane({
  name,
  server,
  detail,
  loading,
  error,
  errorCode,
  acts,
  onChange,
  onRemove,
  onRefresh,
}: {
  name: string;
  server: string;
  detail: StackDetail | null;
  loading: boolean;
  error: string;
  errorCode: string;
  acts: StackActions;
  onChange: (name: string) => void;
  onRemove: (name: string) => void;
  onRefresh: () => void;
}) {
  const busy = acts.busy?.name === name ? acts.busy.act : "";
  const up = acts.up?.name === name ? acts.up.up : null;
  const refusal = acts.refusal?.name === name ? acts.refusal : null;
  const actionError = acts.error?.name === name ? acts.error.text : "";
  const note = acts.note?.name === name ? acts.note.text : "";
  const canRestart = !!detail?.containers.length && !detail.containers.every((container) => container.own);

  if (error) {
    return (
      <section class="sk-detail" aria-label={`${name} details`}>
        <div class="sk-dhead">
          <h2 class="ph-section">{name}</h2>
        </div>
        {errorCode === "two_factor_required" ? (
          <TwoFactor message={error} />
        ) : (
          <>
            <p class="dk-err" role="alert">
              {error}
            </p>
            <button type="button" class="dk-btn" onClick={onRefresh}>
              Try again
            </button>
          </>
        )}
      </section>
    );
  }
  if (!detail) {
    return (
      <section class="sk-detail" aria-label={`${name} details`}>
        <p class="dk-muted" role="status">
          {loading ? "Loading…" : `No stack called ${name} on this server.`}
        </p>
      </section>
    );
  }

  const state = stackState(detail.containers);
  const running = detail.containers.some((c) => c.state === "running" || c.state === "restarting");
  return (
    <section class="sk-detail" aria-label={`${name} details`}>
      <div class="sk-dhead">
        <h2 class="ph-section">{name}</h2>
        <span class="sk-state">
          <span class={`dk-dot ${state.tone}`} aria-hidden="true" />
          {state.text}
        </span>
        <div class="sk-acts">
          {running ? (
            <button type="button" class="dk-btn" disabled={!!busy} onClick={() => void acts.stop(name)}>
              {busy === "stop" ? "Stopping…" : "Stop"}
            </button>
          ) : (
            <button type="button" class="dk-btn primary" disabled={!!busy} onClick={() => void acts.start(name)}>
              {busy === "start" ? "Starting…" : "Start"}
            </button>
          )}
          {canRestart && detail.containers.length > 0 && (
            <button type="button" class="dk-btn" disabled={!!busy} onClick={() => void acts.restart(name)}>
              {busy === "restart" ? "Restarting…" : "Restart"}
            </button>
          )}
          <button type="button" class="dk-btn" disabled={!!busy} onClick={() => onChange(name)}>
            Change
          </button>
          <button type="button" class="dk-btn danger" disabled={!!busy} onClick={() => onRemove(name)}>
            Remove
          </button>
          <button type="button" class="dk-btn" disabled={!!busy} onClick={onRefresh}>
            Refresh
          </button>
        </div>
      </div>
      <p class="sk-folder" title={detail.folder}>
        {detail.folder}
      </p>

      {acts.twoFactor && <TwoFactor message={acts.twoFactor} />}
      {note && (
        <p class="dk-ok" role="status">
          {note}
        </p>
      )}
      {actionError && (
        <p class="dk-err" role="alert">
          {actionError}
        </p>
      )}
      {up && <UpNote up={up} kind={acts.up?.kind ?? "start"} />}
      {refusal && (
        <AcceptRisks
          key={`${refusal.risks.join("|")}#${refusal.problems.join("|")}`}
          risks={refusal.risks}
          problems={refusal.problems}
          busy={!!busy}
          goLabel="Start"
          onGo={(accepted) => void acts.start(name, accepted)}
        />
      )}

      <section class="sk-section" aria-label="Containers">
        <h2 class="ph-section">
          Containers <small>{detail.containers.length}</small>
        </h2>
        {detail.containers.length === 0 ? (
          <p class="dk-muted">No containers. Start it to make them.</p>
        ) : (
          <table class="sk-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Service</th>
                <th>State</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {detail.containers.map((c) => (
                <tr key={c.name}>
                  <td class="sk-mono sk-cut" title={c.name}>
                    {c.name}
                  </td>
                  <td data-label="Service">{c.service || "—"}</td>
                  <td data-label="State">
                    <span class={`dk-dot ${toneOf(c.state)}`} aria-hidden="true" /> {c.state || "unknown"}
                  </td>
                  <td data-label="Status" class="sk-cut" title={c.status}>
                    {c.status || "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section class="sk-section" aria-label="Env file">
        <h2 class="ph-section">
          Env file <small>{detail.env_keys.length ? `${detail.env_keys.length} ${detail.env_keys.length === 1 ? "name" : "names"}` : ""}</small>
        </h2>
        {detail.env_keys.length ? (
          <>
            <p class="dk-muted">These names are in it. The values are secret and never shown.</p>
            <ul class="sk-names">
              {detail.env_keys.map((k) => (
                <li key={k}>
                  <code class="sk-mono">{k}</code>
                  {detail.vault_refs[k] && <span class="dk-muted">From Passwords</span>}
                </li>
              ))}
            </ul>
            {Object.keys(detail.vault_refs).length > 0 && (
              <button type="button" class="dk-btn sk-fromvault" disabled={!!busy} onClick={() => void acts.update(name, server, detail.vault_refs)}>
                {busy === "update" ? "Updating…" : "Update from the vault"}
              </button>
            )}
          </>
        ) : (
          <p class="dk-muted">It has no env file.</p>
        )}
      </section>

      <section class="sk-section" aria-label="Compose file">
        <h2 class="ph-section">Compose file</h2>
        <pre class="sk-compose">{detail.compose || "It is empty."}</pre>
        {detail.compose && (
          <button type="button" class="dk-btn" onClick={() => saveText(`${name}-compose.yaml`, detail.compose, "application/yaml")}>
            Save compose file
          </button>
        )}
      </section>
    </section>
  );
}
