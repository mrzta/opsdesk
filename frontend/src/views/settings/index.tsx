// Settings: one line per part with its state, from the live `settings` record.
import { ago } from "../../format";
import { useSettings } from "../../settings-store";
import { useTick } from "../../store";
import { Pill } from "./common";
import { Skeleton } from "../../ui";
import { PageHead } from "../../page-head";

export function SettingsIndexView() {
  const { settings, error } = useSettings();
  useTick(30);
  const parts = [...(settings?.parts ?? [])].sort((a, b) =>
    (b.state.tone === "warn" || b.state.tone === "bad" ? 1 : 0)
      - (a.state.tone === "warn" || a.state.tone === "bad" ? 1 : 0)
  );
  const ok = parts.filter((p) => p.state.tone === "ok").length;
  const attention = parts.filter((p) => p.state.tone === "warn" || p.state.tone === "bad");
  return (
    <div class="board settings-page">
      <PageHead
        title="Settings"
        status={error ? "Settings are not available" : settings ? (attention.length ? `${attention.length} ${attention.length === 1 ? "part needs" : "parts need"} a look` : `${ok} of ${parts.length} parts are ready`) : "Loading settings"}
        tone={error ? "bad" : attention.length ? "warn" : undefined}
      />
      {error && <p class="error" role="alert">{error}</p>}
      {!settings && !error && <Skeleton />}
      {settings && (
        <>
          <ul class="settings-parts" aria-label="Settings parts">
            {parts.map((p) => (
              <li class="settings-part-row" key={p.id}>
                <div class="settings-part-name">
                  <strong>{p.label}</strong>
                  <span class="settings-part-detail">{p.state.detail || p.state.label}</span>
                  {p.state.since > 0 && <span class="settings-part-detail">Changed {ago(p.state.since)}</span>}
                </div>
                <Pill state={p.state} />
                <a class="bt" href={`/app${p.path}`}>Open</a>
              </li>
            ))}
            <li class="settings-part-row">
              <div class="settings-part-name">
                <strong>Colours</strong>
                <span class="settings-part-detail">Dark colour scheme used by the website and the Windows app.</span>
              </div>
              <span class="settings-state">Dark only</span>
              <a class="bt" href="/app/settings/colours">Open</a>
            </li>
          </ul>
        </>
      )}
    </div>
  );
}
