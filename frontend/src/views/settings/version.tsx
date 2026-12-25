// Settings → OpsDesk version: what runs and what's available.
// OpsDesk runs in Docker; a new release is installed by pulling the image.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { ago } from "../../format";
import { useSettings } from "../../settings-store";
import { useTick } from "../../store";
import { Crumbs, Pill, Status, op, useSettingsAction } from "./common";
import { Skeleton } from "../../ui";
import { failText } from "../../crash";

type Release = { version: string; published_at?: string; body?: string };
type Overview = {
  installed: string;
  check: { checked_at?: number; error?: string; latest?: Release; newer?: Release[]; update_available?: boolean; command?: string };
};

const UPDATE_COMMAND = "docker compose pull && docker compose up -d";

export function VersionView() {
  const { settings, version } = useSettings();
  const [o, setO] = useState<Overview | null>(null);
  const [error, setError] = useState("");
  const [n, setN] = useState(0);
  const act = useSettingsAction(() => setN((x) => x + 1));
  useTick(30);
  useEffect(() => {
    read<Overview>("updates.overview").then((r) => (setO(r), setError("")), (e) => setError(failText(e)));
  }, [version, n]);
  if (error) return <p class="error" role="alert">{error}</p>;
  if (!o) return <Skeleton />;
  const part = settings?.parts.find((p) => p.id === "version");
  const latest = o.check.latest?.version;
  const command = o.check.command || UPDATE_COMMAND;
  return (
    <>
      <Crumbs here="OpsDesk version" />
      <div class="head">
        <h2 class="ph-section">OpsDesk version</h2>
        {part && <Pill state={part.state} />}
      </div>
      <Status error={act.error} note={act.note} />
      <section class="card flow" aria-labelledby="verNow">
        <h2 id="verNow">Running {o.installed}</h2>
        {o.check.update_available && latest ? (
          <>
            <p>{latest} is available{o.check.newer && o.check.newer.length > 1 ? ` (${o.check.newer.length} newer releases)` : ""}.</p>
            <p class="sub">OpsDesk runs in Docker. Update it on the server with:</p>
            <code class="cmd">{command}</code>
          </>
        ) : o.check.error ? (
          <p class="muted">Could not check for updates{o.check.checked_at ? `, last tried ${ago(o.check.checked_at)}` : ""}.</p>
        ) : (
          <p class="muted">Up to date{o.check.checked_at ? `, checked ${ago(o.check.checked_at)}` : ""}.</p>
        )}
        {o.check.error && <p class="error" role="alert">Last check failed: {o.check.error}</p>}
        <div class="btn-row">
          <button type="button" class="btn secondary" disabled={act.busy} onClick={() => act.run(() => op("updates.check"), () => "Checked.")}>Check now</button>
        </div>
      </section>
    </>
  );
}
