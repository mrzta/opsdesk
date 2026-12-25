// The list of saved Online sites and each site's actions.
import { Empty } from "../../ui";
import { St } from "../dash/bits";
import { Confirm, op } from "./common";
import { asSaved, siteStatus, type OnlineSite, type WarningsOnly } from "./online-data";

export function OnlineSites({
  sites,
  domains,
  enabled,
  port,
  busyId,
  rowError,
  edit,
  runSite,
}: {
  sites: OnlineSite[];
  domains: { zone: string; certificate: boolean }[];
  enabled: boolean;
  port: number;
  busyId: string;
  rowError: { id: string; message: string } | null;
  edit: (site: OnlineSite) => void;
  runSite: (site: OnlineSite, fn: () => Promise<WarningsOnly>, done: string) => Promise<void>;
}) {
  return (
    <section class="pn w8 wd" aria-label="Sites">
      <div class="pn-h">
        <h2 class="ph-section">Sites</h2>
        {sites.length > 0 && <span class="s">{sites.length}</span>}
      </div>
      {sites.length === 0 ? (
        <div class="pb">
          <Empty title="No site yet">
            {domains.length === 0 ? (
              <>Add a domain on the <a href="/app/network/domains">Domains</a> page, then use + at the top to put a site online.</>
            ) : (
              <>Use + at the top to put a site online.</>
            )}
          </Empty>
        </div>
      ) : (
        <ul class="rows on-sites">
          {sites.map((s) => {
            const title = s.url ? s.url.replace(/^https?:\/\//, "") : `${s.name}.${s.zone}:${port}`;
            const meta = `${s.app || `Port ${s.port}`} on ${s.host}`;
            const who = s.access === "signin" ? "Asks for your OpsDesk sign-in" : "Everyone on the internet";
            const status = siteStatus(s);
            const busy = busyId === s.id;
            return (
              <li key={s.id} class="on-site">
                <div class="on-site-main">
                  <span class="two">
                    <strong>{title}</strong>
                    <small>{meta}</small>
                  </span>
                  <span class="on-site-who">{who}</span>
                  <span class="on-site-state">
                    <St tone={status.tone}>{status.label}</St>
                    {s.detail && s.state !== "up" && <small class="s">{s.detail}</small>}
                  </span>
                </div>
                <div class="on-site-acts">
                  {s.on && enabled && <a class="btn secondary" href={s.url} target="_blank" rel="noreferrer">Open</a>}
                  <button type="button" class="btn secondary" disabled={busy} onClick={() => edit(s)}>Edit</button>
                  {s.on ? (
                    <button type="button" class="btn secondary" disabled={busy} onClick={() => void runSite(s, () => op<WarningsOnly>("online.save", asSaved(s, false)), "Taken offline.")}>
                      {busy ? "Working…" : "Take offline"}
                    </button>
                  ) : (
                    <button type="button" class="btn secondary" disabled={busy} onClick={() => void runSite(s, () => op<WarningsOnly>("online.save", asSaved(s, true)), "Put online.")}>
                      {busy ? "Working…" : "Put online"}
                    </button>
                  )}
                  <Confirm label="Remove" title={`Remove ${title}?`} confirmLabel="Remove" secondary busy={busy} onConfirm={() => runSite(s, () => op<WarningsOnly>("online.remove", { id: s.id }), "Removed.")}>
                    {`${title} stops answering from the internet. The stack on ${s.host} keeps running.`}
                  </Confirm>
                  {rowError?.id === s.id && <p class="error on-site-error" role="alert">{rowError.message}</p>}
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
