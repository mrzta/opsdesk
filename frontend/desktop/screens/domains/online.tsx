import { useEffect, useState } from "preact/hooks";
import { call, read } from "../../../src/api";
import { ask } from "../../../src/modal";
import { OnlineForm } from "../../../src/views/network/online-form";
import {
  siteStatus,
  type OnlineSaveResult,
  type OnlineSite,
  type OnlineSwitchResult,
  type OnlineViewData,
  type WarningsOnly,
} from "../../../src/views/network/online-data";
import { failText } from "../../../src/crash";
import { VpnHead } from "../../../src/views/network/vpn-head";
import { useDomainsChanged } from "../../../src/views/network/domains/use-domains";

const errText = failText;

export function OnlineScreen() {
  const [data, setData] = useState<OnlineViewData | null>(null);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState("");
  const [busy, setBusy] = useState("");
  const [notice, setNotice] = useState<{ warn: boolean; text: string } | null>(null);

  function showNotice(summary: string, warnings?: string[]) {
    const list = warnings ?? [];
    setNotice({ warn: list.length > 0, text: [summary, ...list].join(" ") });
  }

  async function load() {
    setError("");
    try { setData(await read<OnlineViewData>("online.view")); } catch (e) { setError(errText(e)); }
  }
  useEffect(() => {
    void load();
    const timer = setInterval(() => document.visibilityState === "visible" && void load(), 20000);
    return () => clearInterval(timer);
  }, []);
  useDomainsChanged(load);

  const chosen = selected ? data?.sites.find((s) => s.id === selected) ?? null : null;

  async function switchPublic(on: boolean) {
    const yes = await ask<boolean>(on ? "Turn public access on?" : "Take everything offline?", (close) => (
      <div class="dm-confirm">
        <p>{on
          ? `Turning it on opens port ${data?.port} on ${data?.server}. Sites set to online become reachable from the internet.`
          : "All sites online stop answering from the internet at once. Your list stays as it is."}</p>
        <div class="dm-actions"><button type="button" onClick={() => close(true)}>{on ? "Turn on" : "Take offline"}</button><button type="button" onClick={() => close(false)}>Cancel</button></div>
      </div>
    ));
    if (!yes) return;
    setBusy("switch");
    setError(""); setNotice(null);
    try {
      const r = await call<OnlineSwitchResult>("online.switch", { on });
      showNotice(on ? "Public access is on." : "Public access is off.", r.warnings);
      await load();
    } catch (e) { setError(errText(e)); } finally { setBusy(""); }
  }

  async function runSite(site: OnlineSite, on: boolean) {
    setBusy(site.id); setError(""); setNotice(null);
    try {
      const r = await call<WarningsOnly>("online.save", { id: site.id, name: site.name, zone: site.zone, host_id: site.host_id, app: site.app, port: site.port, scheme: site.scheme, insecure: site.insecure, access: site.access, on, address: site.host_id === "other" ? site.host : "" });
      showNotice(on ? "Site is online." : "Site is offline.", r.warnings);
      await load();
    } catch (e) { setError(errText(e)); } finally { setBusy(""); }
  }

  async function removeSite(site: OnlineSite) {
    const yes = await ask<boolean>(`Remove ${site.name}.${site.zone}?`, (close) => (
      <div class="dm-confirm"><p>The site stops answering from the internet. The app keeps running.</p><div class="dm-actions"><button type="button" class="dm-danger" onClick={() => close(true)}>Remove</button><button type="button" onClick={() => close(false)}>Cancel</button></div></div>
    ));
    if (!yes) return;
    setBusy(site.id); setError(""); setNotice(null);
    try { await call("online.remove", { id: site.id }); showNotice("Removed."); await load(); } catch (e) { setError(errText(e)); } finally { setBusy(""); }
  }

  const onSiteSaved = (r: OnlineSaveResult, summary: string) => {
    setError("");
    showNotice(summary, r.warnings);
    void load();
  };

  return (
    <div class="vpn-page">
      <VpnHead on="Online" />
      <div class="vpn-body">
      {error && <p class="dm-error" role="alert">{error}</p>}
      {notice && <p class={notice.warn ? "dm-error" : "dm-ok"} role={notice.warn ? "alert" : "status"}>{notice.text}</p>}
      {!data && !error && <p class="dm-muted" role="status">Loading Online…</p>}
      {data && (
        <div class="ph-split">
          <aside class="dm-list">
            <button type="button" class={!chosen ? "dm-row dm-selected" : "dm-row"} onClick={() => setSelected("")}>
              <span><strong>The way in</strong><small>Public access and port {data.port}</small></span>
            </button>
            <div class="dm-list-title"><span>Sites</span><button type="button" onClick={() => void openSite(data, undefined, onSiteSaved)}>Add</button></div>
            {data.sites.map((site) => (
              <button type="button" key={site.id} class={chosen?.id === site.id ? "dm-row dm-selected" : "dm-row"} onClick={() => setSelected(site.id)}>
                <span><strong>{site.name}.{site.zone}</strong><small>{siteStatus(site).label} · {site.host}</small></span>
              </button>
            ))}
            {!data.sites.length && <p class="dm-muted dm-empty">No sites yet.</p>}
          </aside>
          <main class="dm-detail">
            {!chosen ? (
              <section class="dm-section">
                <h2 class="ph-section">The way in</h2>
                <p class="dm-muted">Server {data.server}, port {data.port}. OpsDesk itself stays private.</p>
                {data.problems.map((p) => <p class="dm-error" role="alert" key={p}>{p}</p>)}
                <div class="dm-facts">
                  <div><span>Public access</span><strong>{data.enabled ? "On" : "Off"}</strong></div>
                  <div><span>Sites online</span><strong>{data.sites.filter((s) => s.on).length}</strong></div>
                  <div><span>Visitors today</span><strong>{data.visitors_today.toLocaleString()}</strong></div>
                  <div><span>Turned away today</span><strong>{data.refused_today.toLocaleString()}</strong></div>
                </div>
                <button type="button" class="dm-danger" disabled={!data.ready && !data.enabled || busy === "switch"} onClick={() => void switchPublic(!data.enabled)}>
                  {busy === "switch" ? "Working…" : data.enabled ? "Take everything offline" : "Turn public access on"}
                </button>
              </section>
            ) : (
              <section class="dm-section">
                <div class="dm-section-head"><h2 class="ph-section">{chosen.name}.{chosen.zone}</h2><span class={`dm-state ${siteStatus(chosen).tone}`}>{siteStatus(chosen).label}</span></div>
                <dl class="dm-facts">
                  <div><dt>Where</dt><dd>{chosen.app || `Port ${chosen.port}`} on {chosen.host}</dd></div>
                  <div><dt>Address</dt><dd>{chosen.address || chosen.url}</dd></div>
                  <div><dt>Who</dt><dd>{chosen.access === "signin" ? "OpsDesk sign-in" : "Everyone"}</dd></div>
                  <div><dt>State</dt><dd>{chosen.detail || siteStatus(chosen).label}</dd></div>
                </dl>
                <div class="dm-actions">
                  <button type="button" disabled={busy === chosen.id} onClick={() => void openSite(data, chosen, onSiteSaved)}>Edit</button>
                  <button type="button" disabled={busy === chosen.id} onClick={() => void runSite(chosen, !chosen.on)}>{chosen.on ? "Take offline" : "Put online"}</button>
                  <button type="button" class="dm-danger" disabled={busy === chosen.id} onClick={() => void removeSite(chosen)}>Remove</button>
                </div>
              </section>
            )}
          </main>
        </div>
      )}
      </div>
    </div>
  );
}

async function openSite(
  data: OnlineViewData,
  site: OnlineSite | undefined,
  saved: (r: OnlineSaveResult, summary: string) => void,
) {
  await ask<void>(
    site ? `Change ${site.name}.${site.zone}` : "Put a site online",
    (close) => (
      <div class="web">
        <OnlineForm view={data} site={site} close={close} saved={saved} />
      </div>
    ),
    true,
  );
}
