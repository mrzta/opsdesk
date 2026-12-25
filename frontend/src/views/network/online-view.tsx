// Online public-access page and site controls.
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { read } from "../../api";
import { ago } from "../../format";
import { ask } from "../../modal";
import { useDomainsChanged } from "./domains/use-domains";
import { Skeleton } from "../../ui";
import { PanelError, St } from "../dash/bits";
import { errMessage, op } from "./common";
import { VpnHead } from "./vpn-head";
import { OnlineForm } from "./online-form";
import { type FirstApp, type OnlineSite, type OnlineSwitchResult, type OnlineViewData, type WarningsOnly } from "./online-data";
import { OnlineSites } from "./online-sites";
import { OnlineSwitchConfirm } from "./online-switch-confirm";
export function OnlineView() {
  const [d, setD] = useState<OnlineViewData | null>(null);
  const [loadError, setLoadError] = useState("");
  const [notice, setNotice] = useState<{ kind: "ok" | "warn"; text: string } | null>(null);
  const [rowError, setRowError] = useState<{ id: string; message: string } | null>(null);
  const [busySite, setBusySite] = useState("");
  const [confirmSwitch, setConfirmSwitch] = useState<boolean | null>(null);
  const [switching, setSwitching] = useState(false);
  const [switchError, setSwitchError] = useState("");
  const alive = useRef(true);
  const load = useMemo(
    () => async () => {
      try {
        const r = await read<OnlineViewData>("online.view");
        if (!alive.current) return;
        setD(r);
        setLoadError("");
      } catch (e) {
        if (alive.current) setLoadError(errMessage(e));
      }
    },
    [],
  );

  useEffect(() => {
    alive.current = true;
    void load();
    const every = setInterval(() => document.visibilityState === "visible" && void load(), 20000);
    return () => {
      alive.current = false;
      clearInterval(every);
    };
  }, [load]);

  function openForm(site?: OnlineSite, first?: FirstApp) {
    if (!d) return;
    const current = d;
    const trigger = document.activeElement as HTMLElement | null;
    void ask<void>(
      site ? `Change ${site.name}.${site.zone}` : "Put a site online",
      (close) => (
        <OnlineForm
          view={current}
          site={site}
          first={first}
          close={close}
          saved={(r, summary) => {
            const warnings = r.warnings ?? [];
            setNotice({ kind: warnings.length ? "warn" : "ok", text: [summary, ...warnings].join(" ") });
            setRowError(null);
            void load();
          }}
        />
      ),
      true,
    ).then(() => {
      if (trigger?.isConnected) trigger.focus();
      else document.querySelector<HTMLElement>(".tb-add")?.focus();
    });
  }

  // "Put online" on an app's own page comes here with the app: /network/online?app=<server>:<port>
  const asked = useRef(new URLSearchParams(location.search).get("app") ?? "");
  useEffect(() => {
    const m = /^([\w-]+):(\d+)$/.exec(asked.current);
    if (!d || !asked.current) return;
    asked.current = "";
    history.replaceState(history.state, "", location.pathname);
    if (m) openForm(undefined, { host_id: m[1], port: Number(m[2]) });
  }, [d]);

  useDomainsChanged(load); // a site put online from the "Add" window shows at once

  async function runSite(s: OnlineSite, fn: () => Promise<WarningsOnly>, done: string) {
    setBusySite(s.id);
    setRowError(null);
    setNotice(null);
    try {
      const r = await fn();
      const warnings = r.warnings ?? [];
      setNotice({ kind: warnings.length ? "warn" : "ok", text: [done, ...warnings].join(" ") });
      await load();
    } catch (e) {
      setRowError({ id: s.id, message: errMessage(e) });
    } finally {
      setBusySite("");
    }
  }

  async function applySwitch() {
    if (confirmSwitch === null) return;
    const next = confirmSwitch;
    setSwitching(true);
    setSwitchError("");
    setNotice(null);
    try {
      const r = await op<OnlineSwitchResult>("online.switch", { on: next });
      const warnings = r.warnings ?? [];
      setConfirmSwitch(null);
      setNotice({ kind: warnings.length ? "warn" : "ok", text: [next ? "Public access is on." : "Public access is off.", ...warnings].join(" ") });
      await load();
    } catch (e) {
      setSwitchError(errMessage(e));
    } finally {
      setSwitching(false);
    }
  }

  const refusedGroups = useMemo(() => {
    const map = new Map<string, { why: string; site: string; count: number; ips: Set<string>; last: number }>();
    for (const r of d?.refused ?? []) {
      const key = `${r.why}\u0000${r.site}`;
      const grouped = map.get(key);
      if (grouped) {
        grouped.count += 1;
        grouped.ips.add(r.ip);
        if (r.at > grouped.last) grouped.last = r.at;
      } else {
        map.set(key, { why: r.why, site: r.site, count: 1, ips: new Set([r.ip]), last: r.at });
      }
    }
    return [...map.values()].sort((a, b) => b.last - a.last);
  }, [d?.refused]);

  const websites = d?.sites ?? [];
  const domains = d?.domains ?? [];
  const onSites = websites.filter((s) => s.on);
  const upSites = websites.filter((s) => s.on && s.state === "up");
  const badSites = websites.filter((s) => s.on && s.state === "down");
  const unknownSites = websites.filter((s) => s.on && s.state === "unknown");
  const sitesSub = !websites.length
    ? "None yet"
    : !d?.enabled
      ? `${websites.length} saved, public access off`
      : badSites.length
        ? `${badSites.length} not answering`
        : unknownSites.length
          ? `${unknownSites.length} checking`
          : onSites.length
            ? "All answering"
            : "No site switched on";
  const certed = domains.filter((x) => x.certificate).map((x) => x.zone);
  const switchNames = onSites.map((s) => `${s.name}.${s.zone}`).join(", ");
  const switchText = confirmSwitch
    ? `Turning it on opens port ${d?.port} on ${d?.server}. ${
        onSites.length
          ? `${switchNames} ${onSites.length === 1 ? "becomes" : "become"} reachable from the internet.`
          : "No site is set to be online yet, so nothing opens until you put a site online."
      } At home and on the VPN everything keeps working.`
    : onSites.length
      ? `All ${onSites.length} ${onSites.length === 1 ? "site" : "sites"} online stop answering from the internet at once. At home and on the VPN everything keeps working, and your list stays as it is.`
      : "No site is online now. Turning public access off keeps every site off.";

  return (
    <div class="board vpn-page on-page">
      <VpnHead on="Online" />
      <div class="vpn-body">
      {loadError && <PanelError what="Online" message={loadError} retry={() => void load()} />}
      {!d && !loadError && <Skeleton rows={6} label="Reading what is online" />}
      {d?.problems && d.problems.length > 0 && (
        <div class="on-problems" role="alert" aria-label="Problems">
          {d.problems.map((p, i) => <p key={i} class="warn-line">{p}</p>)}
        </div>
      )}
      {notice && <p class={notice.kind === "warn" ? "warn-line" : "ok-note"} role="status">{notice.text}</p>}
      {d && (
        <>
          <ul class="vs v4" aria-label="At a glance">
            <li>
              <div>
                <small>Public access</small>
                <strong>{d.enabled ? "On" : "Off"}</strong>
                <small>{d.server}, port {d.port}</small>
              </div>
            </li>
            <li>
              <div>
                <small>Sites online</small>
                <strong>{upSites.length}</strong>
                <small>{sitesSub}</small>
              </div>
            </li>
            <li>
              <div>
                <small>Visitors today</small>
                <strong>{d.visitors_today.toLocaleString()}</strong>
                <small>Across all sites</small>
              </div>
            </li>
            <li>
              <div>
                <small>Turned away today</small>
                <strong>{d.refused_today.toLocaleString()}</strong>
                <small>Not signed in, or no such site</small>
              </div>
            </li>
          </ul>

          <div class="grid12">
            <OnlineSites
              sites={websites}
              domains={domains}
              enabled={d.enabled}
              port={d.port}
              busyId={busySite}
              rowError={rowError}
              edit={openForm}
              runSite={runSite}
            />

            <section class="pn w4 wd on-way" aria-label="The way in">
              <div class="pn-h">
                <h2 class="ph-section">The way in</h2>
                {!d.ready && <St tone="warn">Not ready</St>}
              </div>
              <ul class="rows on-way-list">
                <li class="on-way-switch-li">
                  <label class="on-way-line">
                    <span class="two">
                      <strong>Public access</strong>
                      <small>
                        {d.enabled ? "On. Sites set to online can be opened from the internet." : "Off. Nothing is reachable from the internet yet."}
                        {!d.ready ? " Something is missing first: see the top of the page." : ""}
                      </small>
                    </span>
                    <input
                      type="checkbox"
                      class="switch"
                      role="switch"
                      aria-label="Public access"
                      checked={d.enabled}
                      disabled={(!d.ready && !d.enabled) || switching || confirmSwitch !== null}
                      onChange={(e) => {
                        setConfirmSwitch(e.currentTarget.checked);
                        setSwitchError("");
                        setNotice(null);
                      }}
                    />
                  </label>
                  {confirmSwitch !== null && (
                    <OnlineSwitchConfirm
                      on={confirmSwitch}
                      switching={switching}
                      error={switchError}
                      text={switchText}
                      apply={() => void applySwitch()}
                      cancel={() => {
                        setConfirmSwitch(null);
                        setSwitchError("");
                      }}
                    />
                  )}
                </li>
                <li>
                  <span class="two">
                    <strong>Port {d.port}</strong>
                    <small>{d.enabled ? `Your router has to pass TCP ${d.port} on to ${d.server}` : "Closed until public access is on"}</small>
                  </span>
                  <St tone={d.enabled ? (d.ready ? "ok" : "warn") : "idle"}>{d.enabled ? (d.ready ? "Listening" : "Not ready") : "Closed"}</St>
                </li>
                <li>
                  <span class="two">
                    <strong>Names</strong>
                    <small>Point to your home, kept current at Cloudflare</small>
                  </span>
                  <St tone={domains.length ? "ok" : "idle"}>
                    {domains.length ? `${domains.length} ${domains.length === 1 ? "domain" : "domains"}` : "None"}
                  </St>
                </li>
                <li>
                  <span class="two">
                    <strong>Certificate</strong>
                    <small>
                      {certed.length
                        ? `*.${certed[0]}${certed.length > 1 ? ` and ${certed.length - 1} more` : ""}, renews by itself`
                        : domains.length
                          ? "Gets one when the first site is saved"
                          : "No domain yet"}
                    </small>
                  </span>
                  <St tone={certed.length ? "ok" : "idle"}>{certed.length ? "Ready" : domains.length ? "On save" : "None"}</St>
                </li>
                <li>
                  <span class="two">
                    <strong>OpsDesk itself</strong>
                    <small>Only at home and on the VPN</small>
                  </span>
                  <St tone="idle">Private</St>
                </li>
              </ul>
            </section>

            <section class="pn w12" aria-label="Turned away">
              <div class="pn-h">
                <h2 class="ph-section">Turned away</h2>
                <span class="s">Last 24 hours</span>
              </div>
              <ul class="rows on-refused">
                {refusedGroups.length === 0 ? (
                  <li>
                    <span class="two">
                      <strong>Nobody was turned away today</strong>
                      <small>Requests for sites that do not exist, or without the right access, show here.</small>
                    </span>
                  </li>
                ) : (
                  refusedGroups.map((g) => {
                    const ips = [...g.ips];
                    const shown = ips.slice(0, 3).join(", ");
                    return (
                      <li key={`${g.why}|${g.site}`}>
                        <span class="two">
                          <strong>{g.site ? `${g.why} on ${g.site}` : g.why}</strong>
                          <small>
                            {g.count} {g.count === 1 ? "request" : "requests"} from {g.ips.size} {g.ips.size === 1 ? "address" : "addresses"}
                            {shown ? `: ${shown}${g.ips.size > 3 ? ` and ${g.ips.size - 3} more` : ""}` : ""}. Last {ago(g.last)}.
                          </small>
                        </span>
                      </li>
                    );
                  })
                )}
              </ul>
            </section>
          </div>
        </>
      )}
      </div>
    </div>
  );
}
