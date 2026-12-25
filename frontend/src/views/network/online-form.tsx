// Online site creation and editing form.
import { useEffect, useMemo, useState } from "preact/hooks";
import { read } from "../../api";
import { Bar } from "../../progress";
import { errMessage, op } from "./common";
import { OTHER, withTimeout, keyOf, type FirstApp, type OnlineApp, type OnlineSaveResult, type OnlineSite, type OnlineTestResult, type OnlineViewData } from "./online-data";
import { OnlineFormSteps } from "./online-form-steps";
export function OnlineForm({
  view,
  site,
  first,
  close,
  saved,
}: {
  view: OnlineViewData;
  site?: OnlineSite;
  first?: FirstApp;
  close: (v?: void) => void;
  saved: (r: OnlineSaveResult, summary: string) => void;
}) {
  const domains = view.domains;
  const hosts = view.hosts;
  const editing = !!site;
  const [hostId, setHostId] = useState(() => {
    if (site) {
      if (site.host_id === OTHER || hosts.some((h) => h.id === site.host_id)) return site.host_id;
    }
    return first && hosts.some((h) => h.id === first.host_id) ? first.host_id : "";
  });
  const [zone, setZone] = useState(() => {
    if (site && domains.some((d) => d.zone === site.zone)) return site.zone;
    return domains.find((d) => d.certificate)?.zone ?? domains[0]?.zone ?? "";
  });
  const [name, setName] = useState(site?.name ?? "");
  const [access, setAccess] = useState<"signin" | "everyone">(site?.access ?? "signin");
  const [choice, setChoice] = useState(() => (site ? (site.app && site.host_id !== OTHER ? keyOf(site) : "port") : ""));
  const other = hostId === OTHER;
  const [address, setAddress] = useState(site?.host_id === OTHER ? site.host : "");
  const [want, setWant] = useState<"" | "http" | "https">("");
  const [port, setPort] = useState(() => (site ? String(site.port) : ""));
  const [tested, setTested] = useState<OnlineTestResult | null>(() =>
    site ? { ok: true, detail: "", scheme: site.scheme, insecure: site.insecure } : null,
  );
  const [testError, setTestError] = useState("");
  const [testing, setTesting] = useState(false);
  const [apps, setApps] = useState<OnlineApp[] | null>(null);
  const [appsError, setAppsError] = useState("");
  const [appsLoading, setAppsLoading] = useState(false);
  const [appsTry, setAppsTry] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const selectedHost = hosts.find((h) => h.id === hostId) ?? null;
  const selectedDomain = domains.find((d) => d.zone === zone) ?? null;
  const needsCert = !!selectedDomain && !selectedDomain.certificate;

  useEffect(() => {
    if (!hostId || other) {
      setApps(null);
      setAppsError("");
      setAppsLoading(false);
      return;
    }
    let alive = true;
    setApps(null);
    setAppsError("");
    setAppsLoading(true);
    read<{ apps: OnlineApp[] }>("online.apps", { host_id: hostId }).then(
      (r) => {
        if (!alive) return;
        setApps(r.apps ?? []);
        setAppsLoading(false);
      },
      (e) => {
        if (!alive) return;
        setAppsError(errMessage(e));
        setAppsLoading(false);
      },
    );
    return () => {
      alive = false;
    };
  }, [hostId, appsTry]);

  // A new site starts on the first app that answers, with the name it suggests.
  useEffect(() => {
    if (!apps || editing || choice) return;
    const start = apps.find((a) => a.reachable && first && a.port === first.port) ?? (first ? undefined : apps.find((a) => a.reachable));
    if (!start) return;
    setChoice(keyOf(start));
    setName((cur) => cur || start.suggested_name);
  }, [apps, editing, choice]);

  // An older site whose app is no longer listed becomes a custom port choice.
  useEffect(() => {
    if (!apps || !site || !choice.startsWith("app:")) return;
    if (!apps.some((a) => keyOf(a) === choice)) setChoice("port");
  }, [apps, site, choice]);

  const orderedApps = useMemo(
    () => (apps ? [...apps.filter((a) => a.reachable), ...apps.filter((a) => !a.reachable)] : []),
    [apps],
  );
  const chosen = choice.startsWith("app:") ? apps?.find((a) => keyOf(a) === choice) ?? null : null;
  const portText = port.trim();
  const portNum = Number(portText);
  const portOk = /^\d+$/.test(portText) && portNum >= 1 && portNum <= 65535;
  const effectivePort = chosen
    ? chosen.port
    : choice === "port"
      ? portOk
        ? portNum
        : 0
      : site && choice.startsWith("app:")
        ? site.port
        : 0;
  const otherServer = other ? !!address.trim() : !!selectedHost && !selectedHost.here;
  const place = other ? address.trim() || "…" : selectedHost?.name ?? "…";
  const siteHost = name.trim() && zone ? `${name.trim()}.${zone}` : "…";
  const routeText = `Visitor → ${siteHost}:${view.port} → ${view.server} → ${place}, port ${effectivePort || "…"}`;
  const appReady = !!chosen && chosen.reachable;
  const portReady = choice === "port" && !!tested?.ok && portOk;
  const canSave = !!hostId && !!zone && !!name.trim() && (appReady || portReady);
  const buttonLabel = busy
    ? needsCert
      ? "Getting certificate…"
      : "Saving…"
    : !view.enabled
      ? "Save"
      : editing
        ? "Save"
        : "Put online";

  function pickHost(id: string) {
    if (id === hostId) return;
    setHostId(id);
    setChoice(id === OTHER ? "port" : "");
    setAddress("");
    setWant("");
    setApps(null);
    setAppsError("");
    setTested(null);
    setTestError("");
    setPort("");
    setError("");
  }

  function selectApp(a: OnlineApp) {
    setChoice(keyOf(a));
    setTested(null);
    setTestError("");
    setError("");
    if (!site || !name.trim()) setName(a.suggested_name);
  }

  function selectPort() {
    setChoice("port");
    setTested(null);
    setTestError("");
    setError("");
  }

  async function runTest() {
    if (!hostId || !portOk || testing || (other && !address.trim())) return;
    setTesting(true);
    setTestError("");
    setTested(null);
    try {
      const r = await withTimeout(
        read<OnlineTestResult>("online.test", { host_id: hostId, port: portNum, scheme: want, address: other ? address.trim() : "" }),
        30_000,
        "The server took too long to answer (30 seconds).",
      );
      if (r.ok) setTested(r);
      else setTestError(r.detail || "It did not answer.");
    } catch (e) {
      setTestError(errMessage(e));
    } finally {
      setTesting(false);
    }
  }

  async function submit(e: Event) {
    e.preventDefault();
    if (!canSave || busy) return;
    setBusy(true);
    setError("");
    const payload = {
      id: site?.id ?? "",
      name: name.trim(),
      zone,
      host_id: hostId,
      app: choice === "port" ? "" : chosen!.app,
      address: other ? address.trim() : "",
      port: effectivePort,
      scheme: choice === "port" ? tested!.scheme : chosen!.scheme,
      insecure: choice === "port" ? tested!.insecure : chosen!.insecure,
      access,
      on: site ? site.on : true,
    };
    try {
      const r = await withTimeout(
        op<OnlineSaveResult>("online.save", payload),
        330_000,
        "OpsDesk is still waiting for the certificate. Try again in a minute.",
      );
      const summary = site ? "Saved." : view.enabled ? "Site is online." : "Saved.";
      saved(r, summary);
      close();
    } catch (e) {
      setError(errMessage(e));
    } finally {
      setBusy(false);
    }
  }

  if (domains.length === 0) {
    return (
      <div class="on-form">
        <div class="on-nodomain">
          <p>No domain is ready yet. Add a domain first, then put a site online.</p>
          <p>
            <a href="/app/network/domains" onClick={() => close()}>Go to the Domains page</a>
          </p>
          <div class="btn-row">
            <button type="button" class="btn secondary" onClick={() => close()}>Close</button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div class="on-form">
      <form class="net-form" onSubmit={submit} autoComplete="off">
        <OnlineFormSteps
          hosts={hosts}
          hostId={hostId}
          other={other}
          selectedHostName={selectedHost?.name ?? "the server"}
          appsLoading={appsLoading}
          appsError={appsError}
          setAppsTry={setAppsTry}
          orderedApps={orderedApps}
          choice={choice}
          pickHost={pickHost}
          selectApp={selectApp}
          selectPort={selectPort}
          address={address}
          setAddress={setAddress}
          setWant={setWant}
          port={port}
          setPort={setPort}
          portOk={portOk}
          testing={testing}
          busy={busy}
          runTest={runTest}
          setTested={setTested}
          testError={testError}
          tested={tested}
          domains={domains}
          name={name}
          setName={setName}
          zone={zone}
          setZone={setZone}
          needsCert={needsCert}
          access={access}
          setAccess={setAccess}
          setTestError={setTestError}
          setError={setError}
          routeText={routeText}
          otherServer={otherServer}
          place={place}
        />
        {!view.enabled && <p class="on-off-note">The site opens once public access is on.</p>}

        <div class="on-submit">
          {error && <p class="error" role="alert">{error}</p>}
          {busy && needsCert && (
            <div class="on-progress" role="status">
              <Bar share={null} label="Getting the certificate" />
              <p class="s">Getting the certificate for {zone}. This takes a minute or two.</p>
            </div>
          )}
          <div class="btn-row">
            <button type="submit" class="btn" disabled={!canSave || busy}>{buttonLabel}</button>
            <button type="button" class="btn secondary" disabled={busy} onClick={() => close()}>Cancel</button>
          </div>
        </div>
      </form>
    </div>
  );
}

