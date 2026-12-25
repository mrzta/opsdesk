// Network: is the VPN fine, traffic now, who is connected, the exit nodes and the local network.
// DNS, Domains and Online have screens of their own; the tabs (vpn-head.tsx) lead to them.
import { useCallback, useEffect, useState } from "preact/hooks";
import { read } from "../../../src/api";
import { ago, rate } from "../../../src/format";
import { useSteadyRates } from "../../../src/steady";
import { loadNetwork, loadServices, useDevices, useNetwork, useServices, useTick } from "../../../src/store";
import { openPage } from "../../nav";
import { errText } from "../../pieces";
import { Notices } from "./attention";
import { readLinks, type Links } from "./data";
import { Devices } from "./devices";
import { Exits } from "./exits";
import { Lan } from "./lan";
import { Failed, Status, useAction } from "./parts";
import { ServerTab, type ServerInfo } from "./server";
import { VpnHead } from "../../../src/views/network/vpn-head";
import "./network.css";
import "./phone-network.css";

const tabFor = (path: string) => (path.endsWith("/exits") ? "Exits" : path.endsWith("/lan") ? "LAN" : path.endsWith("/vpn") || path.endsWith("/vpn/server") ? "Server" : "Connected");

export function Screen({ path }: { path: string }) {
  const { network: n, error, timedOut } = useNetwork();
  const { devices, loaded, error: devicesError } = useDevices();
  const { services } = useServices();
  const rates = useSteadyRates();
  const [links, setLinks] = useState<Links | null>(null);
  const [linksError, setLinksError] = useState("");
  const [info, setInfo] = useState<ServerInfo | null>(null);
  const [infoError, setInfoError] = useState("");
  const loadLinks = useCallback(() => readLinks().then((r) => (setLinks(r), setLinksError("")), (e) => setLinksError(errText(e))), []);
  const loadInfo = useCallback(() => read<ServerInfo>("server.settings").then((r) => (setInfo(r), setInfoError("")), (e) => setInfoError(errText(e))), []);
  const act = useAction(() => Promise.all([loadNetwork(), loadServices(), loadLinks(), loadInfo()]));
  const tab = tabFor(path);
  useTick(15);
  useEffect(() => {
    void loadInfo();
    void loadLinks();
    const t = setInterval(() => !document.hidden && void loadLinks(), 20000); // a node that stops answering shows by itself
    return () => clearInterval(t);
  }, []);
  useEffect(() => act.clear(), [tab]);

  const b = n?.dns.blocking;
  const counts = n?.services.counts;
  const checks = counts ? (counts.up ?? 0) + (counts.slow ?? 0) + (counts.down ?? 0) : 0;
  const zones = n?.dns.internal.zones ?? [];
  return (
    <div class="vpn-page nt-screen">
      <VpnHead on={tab} />
      <div class="vpn-body">
      {error && <Failed message={error} retry={() => void loadNetwork()} />}
      {n && tab === "Connected" && <Notices network={n} links={links} info={info} services={services} act={act} />}
      {tab === "Connected" && (
        <>
          {linksError && <Failed message={`Exit nodes: ${linksError}`} retry={() => void loadLinks()} />}
          <Devices devices={devices} loaded={loaded} error={devicesError} links={links} act={act} />
        </>
      )}
      {tab === "Exits" && <Exits links={links} error={linksError} retry={() => void loadLinks()} act={act} />}
      {tab === "LAN" && (n ? <Lan lan={n.lan} act={act} /> : !error && !timedOut && <p class="dk-muted" role="status">Loading local network…</p>)}
      {tab === "Server" && (n ? <ServerTab vpn={n.vpn} info={info} error={infoError} retry={() => void loadInfo()} act={act} /> : !error && !timedOut && <p class="dk-muted" role="status">Loading server details…</p>)}
      {tab !== "Connected" ? null : n && b && counts ? (
        <dl class="nt-figs">
          {!!n.vpn.up_since && (
            <div>
              <dt>Up for</dt>
              <dd>{ago(n.vpn.up_since).replace(" ago", "")}</dd>
            </div>
          )}
          <div title="Average of 30 seconds">
            <dt>Download now</dt>
            <dd>{rates ? rate(rates.down) : "—"}</dd>
          </div>
          <div title="Average of 30 seconds">
            <dt>Upload now</dt>
            <dd>{rates ? rate(rates.up) : "—"}</dd>
          </div>
          <div>
            <dt>Services answering</dt>
            <dd><button type="button" class="dk-link" onClick={() => openPage("/apps")}>{checks ? `${counts.up ?? 0} of ${checks}` : "No checks yet"}</button></dd>
          </div>
          <div>
            <dt>DNS today</dt>
            <dd>
              <button type="button" class="dk-link" onClick={() => openPage("/network/dns")}>
                {n.dns.service.running ? `${b.queries_today.toLocaleString()} lookups, ${b.blocked_pct_today}% blocked` : n.dns.state.label}
              </button>
              {b.paused_until > 0 && " (blocking paused)"}
            </dd>
          </div>
          <div>
            <dt>Domains</dt>
            <dd>
              <button type="button" class="dk-link" title={zones.join(", ")} onClick={() => openPage("/network/domains")}>
                {zones.length ? `${zones.length}, ${n.dns.internal.records.length} names` : "None"}
              </button>
            </dd>
          </div>
        </dl>
      ) : (
        !error && !timedOut && <p class="dk-muted" role="status">Loading summary…</p>
      )}
      <Status act={act} />
      </div>
    </div>
  );
}
