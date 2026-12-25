import { Bell, ChevronRight, Globe, Monitor, Palette, RefreshCw, ShieldCheck, Smartphone, Wrench, Zap } from "lucide-preact";
import { useAlerts, useTick } from "../../../src/store";
import { useSettings } from "../../../src/settings-store";
import type { SettingsPart } from "../../../src/types";
import { openPage } from "../../nav";
import { openNotificationSettings, openPcSection, useHost } from "../../bridge";
import { AlertsPart } from "./parts";
import { CertificatePart, DeviceRulesPart, HealingPart, IntegrationsPart, VersionPart } from "./parts2";
import { WebInterfacePart } from "./web-interface";
import { ColourSchemes } from "../../../src/views/settings/colours";
import { PageHead } from "../../../src/page-head";
import "./settings.css";

export type SettingsSelection = "alerts" | "colours" | "healing" | "certificate" | "integrations" | "version" | "device-rules" | "web-interface";
type RowId = SettingsSelection | "this-pc";
type SettingsRow = { id: RowId; label: string; icon: typeof Bell; detail: string };

const EXTERNAL = [
  { id: "security", label: "Signing in", path: "/settings/security", icon: ShieldCheck },
];

function tone(part: SettingsPart | undefined): "good" | "warn" | "bad" | "idle" {
  return part?.state.tone === "ok" ? "good" : part?.state.tone === "warn" ? "warn" : part?.state.tone === "bad" ? "bad" : "idle";
}

function rank(part: SettingsPart | undefined): number {
  return part?.state.tone === "bad" ? 0 : part?.state.tone === "warn" ? 1 : part?.state.tone === "ok" ? 2 : 3;
}

function readyCount(parts: SettingsPart[]): number {
  return parts.filter((part) => part.state.tone === "ok").length;
}

export function Screen({ path }: { path: string }) {
  const { settings, error: summaryError } = useSettings();
  const { alerts } = useAlerts();
  const host = useHost();
  useTick(30);
  const initial = path.match(/^\/settings\/([^/?]+)(?:[/?]|$)/)?.[1];
  const allowed: SettingsSelection[] = ["alerts", "colours", "healing", "certificate", "integrations", "version", "device-rules", "web-interface"];
  const picked = allowed.includes(initial as SettingsSelection) ? (initial as SettingsSelection) : "alerts";
  const setPicked = (id: SettingsSelection) => openPage(`/settings/${id}`);
  const parts = settings?.parts ?? [];
  const base: SettingsRow[] = [
    { id: "alerts", label: "Alerts", icon: Bell, detail: alerts?.state.detail || parts.find((p) => p.id === "alerts")?.state.detail || "Alert destinations and rules" },
    { id: "colours", label: "Colours", icon: Palette, detail: "Dark colour scheme for the app and website" },
    { id: "healing", label: "Self-healing", icon: Wrench, detail: "Rules that try a fix first" },
    { id: "certificate", label: "Certificate", icon: ShieldCheck, detail: parts.find((p) => p.id === "certificate")?.state.detail || "HTTPS certificate" },
    { id: "integrations", label: "Integrations", icon: Zap, detail: parts.find((p) => p.id === "integrations")?.state.detail || "Registries and AI" },
    { id: "version", label: "OpsDesk server version", icon: RefreshCw, detail: parts.find((p) => p.id === "version")?.state.detail || "OpsDesk on this server" },
    { id: "device-rules", label: "Device rules", icon: ChevronRight, detail: alerts?.overrides.length ? `${alerts.overrides.length} custom rule${alerts.overrides.length === 1 ? "" : "s"}` : "Defaults and paused alerts" },
    { id: "web-interface", label: "Web interface", icon: Globe, detail: "OpsDesk in a browser" },
  ];
  // HostInfo gains kind with the Android host; read it without waiting for that type.
  const phone = host.kind === "phone";
  base.sort((a, b) => rank(parts.find((p) => p.id === a.id)) - rank(parts.find((p) => p.id === b.id)) || a.label.localeCompare(b.label));
  const rows: SettingsRow[] = host.vpn
    ? [{
        id: "this-pc",
        label: phone ? "This phone" : "This PC",
        icon: phone ? Smartphone : Monitor,
        detail: phone ? "Sign-in, app lock, passkey, app updates and Android Auto" : "Start with Windows, alerts and access on this PC",
      }, ...base]
    : base;

  const pick = (id: RowId) => {
    if (id === "this-pc") openPcSection();
    else setPicked(id);
  };

  const move = (e: KeyboardEvent, index: number) => {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    const next = (index + (e.key === "ArrowDown" ? 1 : -1) + rows.length) % rows.length;
    const id = rows[next].id;
    if (id !== "this-pc") setPicked(id);
    (e.currentTarget as HTMLElement).closest(".st-layout")?.querySelectorAll<HTMLButtonElement>(".st-row")[next]?.focus();
  };

  return (
    <>
      <PageHead
        title="Settings"
        status={summaryError ? "Settings are not available" : settings ? `${readyCount(settings.parts)} of ${settings.parts.length} parts are ready` : "Loading settings"}
        tone={summaryError ? "bad" : undefined}
      />
      <div class="st-layout ph-split">
      <aside class="st-list" aria-label="Settings parts">
        {summaryError && <p class="dk-err" role="alert">{summaryError}</p>}
        {!host.notifications && host.kind !== "phone" && (
          <div class="st-off" role="status">
            <strong>Windows notifications are off</strong>
            <p class="dk-muted">{host.notificationReason || "Notifications are turned off for this app in Windows settings."}</p>
            <button type="button" class="dk-btn" onClick={openNotificationSettings}>Open Windows notification settings</button>
          </div>
        )}
        <div class="st-rows">
          {rows.map((row, index) => {
            const part = row.id === "device-rules" || row.id === "this-pc" ? undefined : parts.find((p) => p.id === row.id);
            const Icon = row.icon;
            return (
              <button
                type="button"
                key={row.id}
                class={`st-row${picked === row.id ? " on" : ""}`}
                aria-pressed={picked === row.id}
                onClick={() => pick(row.id)}
                onKeyDown={(e) => move(e, index)}
              >
                <span class={`st-icon ${tone(part)}`}><Icon size={18} strokeWidth={1.75} aria-hidden="true" /></span>
                <span class="st-rowtext"><strong>{row.label}</strong><small>{row.detail}</small></span>
                {picked === row.id && <ChevronRight size={16} aria-hidden="true" />}
              </button>
            );
          })}
        </div>
        <div class="st-links">
          {EXTERNAL.map((link) => (
            <button type="button" class="st-link" key={link.id} onClick={() => openPage(link.path)}>
              <link.icon size={16} strokeWidth={1.75} aria-hidden="true" />
              <span>{link.label}</span>
              <ChevronRight size={16} aria-hidden="true" />
            </button>
          ))}
        </div>
      </aside>
      <main class="st-detail" aria-live="polite">
        {picked === "alerts" && <AlertsPart />}
        {picked === "colours" && <div class="st-detail-inner"><div class="st-head"><h2 class="ph-section">Colours</h2></div><ColourSchemes /></div>}
        {picked === "healing" && <HealingPart />}
        {picked === "certificate" && <CertificatePart />}
        {picked === "integrations" && <IntegrationsPart />}
        {picked === "version" && <VersionPart />}
        {picked === "device-rules" && <DeviceRulesPart />}
        {picked === "web-interface" && <WebInterfacePart />}
      </main>
    </div>
    </>
  );
}
