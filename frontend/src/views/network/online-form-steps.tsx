// The three-step Online site form and route preview.
import { Skeleton } from "../../ui";
import { keyOf, parts, type OnlineApp, type OnlineHost, type OnlineTestResult } from "./online-data";

export function OnlineFormSteps({
  hosts,
  hostId,
  other,
  selectedHostName,
  appsLoading,
  appsError,
  setAppsTry,
  orderedApps,
  choice,
  pickHost,
  selectApp,
  selectPort,
  address,
  setAddress,
  setWant,
  port,
  setPort,
  portOk,
  testing,
  busy,
  runTest,
  testError,
  tested,
  domains,
  name,
  setName,
  zone,
  setZone,
  needsCert,
  access,
  setAccess,
  setTested,
  setTestError,
  setError,
  routeText,
  otherServer,
  place,
}: {
  hosts: OnlineHost[];
  hostId: string;
  other: boolean;
  selectedHostName: string;
  appsLoading: boolean;
  appsError: string;
  setAppsTry: (fn: (n: number) => number) => void;
  orderedApps: OnlineApp[];
  choice: string;
  pickHost: (id: string) => void;
  selectApp: (app: OnlineApp) => void;
  selectPort: () => void;
  address: string;
  setAddress: (value: string) => void;
  setWant: (value: "" | "http" | "https") => void;
  port: string;
  setPort: (value: string) => void;
  portOk: boolean;
  testing: boolean;
  busy: boolean;
  runTest: () => void;
  testError: string;
  tested: OnlineTestResult | null;
  domains: { zone: string; certificate: boolean }[];
  name: string;
  setName: (value: string) => void;
  zone: string;
  setZone: (value: string) => void;
  needsCert: boolean;
  access: "signin" | "everyone";
  setAccess: (value: "signin" | "everyone") => void;
  setTested: (value: OnlineTestResult | null) => void;
  setTestError: (value: string) => void;
  setError: (value: string) => void;
  routeText: string;
  otherServer: boolean;
  place: string;
}) {
  return (
    <>
      <fieldset class="on-step">
        <legend><span class="on-step-no" aria-hidden="true">1</span>Where does it run?</legend>
        <div class="on-choices on-places">
          {hosts.map((h) => (
            <label key={h.id} class="on-choice">
              <input type="radio" name="on-host" value={h.id} checked={hostId === h.id} disabled={!h.online} onChange={() => pickHost(h.id)} />
              <span class="two">
                <strong>{h.name}{h.here && <span class="on-tag">this server</span>}</strong>
                <small>{h.online ? (h.here ? "Public access runs here." : "Reached over the VPN from this server.") : "Offline. It cannot be chosen now."}</small>
              </span>
            </label>
          ))}
          <label class="on-choice">
            <input type="radio" name="on-host" value="other" checked={other} onChange={() => pickHost("other")} />
            <span class="two">
              <strong>Another address</strong>
              <small>A NAS, camera or anything else on your network or VPN.</small>
            </span>
          </label>
        </div>
      </fieldset>

      <fieldset class="on-step">
        <legend><span class="on-step-no" aria-hidden="true">2</span>Which stack?</legend>
        {!hostId ? (
          <p class="muted">Choose a server first.</p>
        ) : appsLoading ? (
          <Skeleton rows={3} label={`Looking for stacks on ${selectedHostName}`} />
        ) : (
          <div class="on-choices">
            {appsError && (
              <div class="on-apps-error">
                <p class="error" role="alert">{appsError}</p>
                <button type="button" class="btn secondary" onClick={() => setAppsTry((n) => n + 1)}>Try again</button>
              </div>
            )}
            {!appsError && orderedApps.length === 0 && !other && <p class="muted">No stack found on {selectedHostName}. Use Another port.</p>}
            {!appsError && orderedApps.map((a) => (
              <label key={keyOf(a)} class={`on-choice${a.reachable ? "" : " off"}`}>
                <input type="radio" name="on-app" value={keyOf(a)} checked={choice === keyOf(a)} disabled={!a.reachable} onChange={() => selectApp(a)} />
                <span class="two">
                  <strong>{a.name}</strong>
                  <small>{a.reachable ? `${a.address}:${a.port}${a.scheme ? ` · ${a.scheme}` : ""}${a.note ? ` · ${a.note}` : ""}` : a.note || "It does not answer right now."}</small>
                </span>
              </label>
            ))}
            <div class="on-choice-wrap">
              {!other && (
                <label class="on-choice">
                  <input type="radio" name="on-app" value="port" checked={choice === "port"} onChange={selectPort} />
                  <span class="two">
                    <strong>Another port</strong>
                    <small>Type a port and test it on {selectedHostName}.</small>
                  </span>
                </label>
              )}
              {choice === "port" && (
                <div class="on-port">
                  <div class="on-port-row">
                    {other && (
                      <label class="field on-address">
                        <span>Address</span>
                        <input
                          autocomplete="off"
                          autocapitalize="none"
                          spellcheck={false}
                          placeholder="192.168.1.20 or nas.lan"
                          value={address}
                          onInput={(e) => {
                            const typed = e.currentTarget.value;
                            const got = parts(typed);
                            const whole = /[:/]/.test(typed);
                            setAddress(whole ? got.address : typed);
                            if (whole && got.port) setPort(got.port);
                            if (whole) setWant(got.scheme);
                            if (whole) e.currentTarget.value = got.address;
                            setTested(null);
                            setTestError("");
                            setError("");
                          }}
                        />
                      </label>
                    )}
                    <label class="field">
                      <span>Port</span>
                      <input inputMode="numeric" autocomplete="off" placeholder="8080" value={port} onInput={(e) => { setPort(e.currentTarget.value); setTested(null); setTestError(""); setError(""); }} />
                    </label>
                    <button type="button" class="btn secondary" disabled={!portOk || testing || busy || (other && !address.trim())} onClick={() => void runTest()}>
                      {testing ? "Testing…" : "Test"}
                    </button>
                  </div>
                  {testError && <p class="error" role="alert">{testError}</p>}
                  {tested?.ok && <p class="ok-note" role="status">{tested.detail || `It answers over ${tested.scheme.toUpperCase()}${tested.insecure ? " (certificate not trusted)" : ""}.`}</p>}
                </div>
              )}
            </div>
          </div>
        )}
      </fieldset>

      <fieldset class="on-step">
        <legend><span class="on-step-no" aria-hidden="true">3</span>Name, domain and who can open it</legend>
        <div class="on-name">
          <label class="field">
            <span>Name</span>
            <input autocomplete="off" autocapitalize="none" spellcheck={false} placeholder="photos" value={name} onInput={(e) => { setName(e.currentTarget.value); setError(""); }} />
          </label>
          <label class="field">
            <span>Domain</span>
            <select value={zone} onChange={(e) => { setZone(e.currentTarget.value); setError(""); }}>
              {domains.map((d) => <option key={d.zone} value={d.zone}>{d.zone}</option>)}
            </select>
          </label>
        </div>
        {needsCert && <p class="on-cert-note">First site on this domain: OpsDesk gets its certificate, about a minute.</p>}
        <fieldset class="on-who">
          <legend>Who can open it?</legend>
          <label>
            <input type="radio" name="on-who" checked={access === "signin"} onChange={() => setAccess("signin")} />
            <span><strong>Only people with your OpsDesk sign-in</strong><small class="s">Asked first, before the stack is reached. Phone apps may not work with this.</small></span>
          </label>
          <label>
            <input type="radio" name="on-who" checked={access === "everyone"} onChange={() => setAccess("everyone")} />
            <span><strong>Everyone</strong><small class="s">Anyone on the internet can open it. The stack's own sign-in is the only protection.</small></span>
          </label>
        </fieldset>
      </fieldset>

      <div class="on-route-box">
        <p class="on-route" aria-label="Route" aria-live="polite">{routeText}</p>
        {otherServer && <p class="s">OpsDesk sets up the forwarding. Nothing is installed on {place}.</p>}
      </div>
    </>
  );
}
