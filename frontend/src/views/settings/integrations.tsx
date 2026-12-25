// Integrations: container registry and the AI assistant, each on its own page. S3 lives in Files.
import { read } from "../../api";
import { useSettings } from "../../settings-store";
import { useTick } from "../../store";
import { Pill } from "../network/common";
import { Crumb, useLoader } from "./common";
import { Skeleton } from "../../ui";

type RegistryConnections = { connections: { id: string; name: string; kind_label: string }[] };
type AiSettings = { settings: { key_set: boolean } };
type Data = {
  registry: RegistryConnections["connections"];
  aiKey: boolean;
};

export function IntegrationsView() {
  const { settings } = useSettings();
  useTick(30);
  const state = settings?.parts.find((p) => p.id === "integrations")?.state;
  const { data, error } = useLoader<Data>(async () => {
    const [registry, ai] = await Promise.all([
      read<RegistryConnections>("registry.connections"),
      read<AiSettings>("ai.settings"),
    ]);
    return { registry: registry.connections, aiKey: !!ai.settings.key_set };
  }, []);
  return (
    <>
      <Crumb here="Integrations" />
      <div class="section-head">
        <h2 class="ph-section">Integrations</h2>
        {state && <Pill state={state} />}
      </div>
      {state?.detail && <p class="muted">{state.detail}</p>}
      {error && <p class="error" role="alert">{error}</p>}
      {!data && !error && <Skeleton />}
      {data && (
        <ul class="list" aria-label="Integrations">
          <li>
            <a class="row" href="/app/apps/registries">
              <span class="who">
                <strong>Container registries (under Docker)</strong>
                <span class="sub">
                  {data.registry.length
                    ? `${data.registry.length} connection${data.registry.length === 1 ? "" : "s"}: ${data.registry.map((c) => c.name).join(", ")}`
                    : "No connections yet."}
                </span>
              </span>
              <span class="bt">Open</span>
            </a>
          </li>
          <li>
            <a class="row" href="/app/settings/integrations/ai">
              <span class="who">
                <strong>AI assistant</strong>
                <span class="sub">{data.aiKey ? "API key saved." : "No API key saved yet."}</span>
              </span>
              <span class="bt">Open</span>
            </a>
          </li>
        </ul>
      )}
    </>
  );
}
