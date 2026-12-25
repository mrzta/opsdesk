// /app/settings and /app/settings/<part>. Each part registers its view here.
import type { JSX } from "preact";
import { SecurityServerView } from "../security/server";
import { AiView } from "./ai";
import { AlertsView } from "./alerts";
import { CertificateView } from "./certificate";
import { ColoursView } from "./colours";
import { HealingView } from "./healing";
import { SettingsIndexView } from "./index";
import { IntegrationsView } from "./integrations";
import { SecurityView } from "./security";
import { VersionView } from "./version";
import { PageHead } from "../../page-head";
import "./settings.css";

const VIEWS: Record<string, () => JSX.Element> = {
  alerts: AlertsView,
  certificate: CertificateView,
  colours: ColoursView,
  healing: HealingView,
  integrations: IntegrationsView,
  security: SecurityView,
  version: VersionView,
};

export function SettingsView({ part }: { part: string }) {
  if (!part) return <SettingsIndexView />;
  if (part === "security/opsdesk") return <SecurityServerView hostId="opsdesk" />;
  if (part === "integrations/ai") return <AiView />;
  const V = VIEWS[part];
  if (V) return (
    <div class="board">
      <PageHead title="Settings" status="" back={{ label: "Settings", href: "/app/settings" }} />
      <V />
    </div>
  );
  return (
    <p>
      There is no such setting. <a href="/app/settings">All settings</a>
    </p>
  );
}
