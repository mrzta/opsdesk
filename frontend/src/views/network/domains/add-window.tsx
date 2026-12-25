// "Add": one window that asks what you want to do, then shows the form that fits, with a way back.
// Opened by the page's buttons, the + menu and search, at any step.
import { useEffect, useRef, useState } from "preact/hooks";
import { read } from "../../../api";
import { ask } from "../../../modal";
import { startTask } from "../../../progress";
import { currentPath, decode, navigate } from "../../../router";
import { loadNetwork, useNetwork } from "../../../store";
import { Skeleton } from "../../../ui";
import { PickButton } from "../../vault/pick-button";
import { errMessage, op, Status } from "../common";
import type { OnlineViewData } from "../online-data";
import { OnlineForm } from "../online-form";
import { KeyForm } from "./keys";
import { CHOICES, KIND, clash, clean, domainHref, keyCovers, suggestPrivate, type Choice, type Kind } from "./kinds";
import { NameForm } from "./names";
import { RecordForm } from "./record-form";
import { domainsChanged, useDomains } from "./use-domains";

export type Step = "choose" | Choice | Kind;

function PrivateForm({ publicNames, privateNames, data, close }: {
  publicNames: string[];
  privateNames: string[];
  data: ReturnType<typeof useDomains>;
  close: (v?: void) => void;
}) {
  const [domain, setDomain] = useState("");
  const [token, setToken] = useState("");
  const [cert, setCert] = useState(true);
  const [devices, setDevices] = useState(false);
  const [ownKey, setOwnKey] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const first = privateNames.length === 0;
  const suggestion = suggestPrivate(publicNames, privateNames);
  const same = clash(domain, publicNames);
  const covered = !!clean(domain) && keyCovers(domain, data.zones ?? []);
  const askKey = cert && (ownKey || !covered);

  async function getCertificate(zone: string) {
    const t = startTask(`Certificate for ${zone}`, { detail: "Asking Let's Encrypt. This can take a few minutes." });
    try {
      const r = await op<{ changed: boolean }>("domains.certificate", { domain: zone }, true);
      t.finish(r.changed ? `${zone} has a new certificate` : `The certificate for ${zone} is not due yet`);
    } catch (e) {
      t.remove();
      throw e;
    }
  }

  async function submit(e: Event) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setNote("");
    try {
      const sending = askKey ? token : "";
      setToken("");
      const r = await op<{ domain: string; has_key: boolean }>("domains.add", {
        domain: clean(domain),
        token: sending,
        no_certificate: !cert,
        devices: !first && devices,
      });
      setDomain("");
      setNote(`${r.domain} is added.${r.has_key ? " Its key works, so the certificate is on its way." : ""}`);
      domainsChanged();
      if (r.has_key) {
        await getCertificate(r.domain);
        domainsChanged();
      }
      close();
      navigate(domainHref(r.domain, "names"));
    } catch (e) {
      setError(errMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form class="net-form" onSubmit={submit} autoComplete="off">
      <p class="muted"><strong>Private.</strong> {KIND.private.says}</p>
      <label class="field">
        <span>Name of the domain</span>
        <input required value={domain} autoCapitalize="none" autoComplete="off" spellcheck={false} placeholder={suggestion || "int.example.com"} onInput={(e) => setDomain(e.currentTarget.value)} />
        <small class="muted">
          Best is a part of a {publicNames.length ? "public domain you have" : "domain you own"}, such as {suggestion || "int.example.com"}.
        </small>
      </label>
      {suggestion && !clean(domain) && (
        <button type="button" class="btn-link dom-suggest" onClick={() => setDomain(suggestion)}>Use {suggestion}</button>
      )}
      {same && (
        <div class="dom-warn" role="alert">
          <p>{same.warning}</p>
          <button type="button" class="btn" disabled={busy} onClick={() => setDomain(same.instead)}>Use {same.instead}</button>
        </div>
      )}
      <label class="check">
        <input type="checkbox" checked={cert} onChange={(e) => setCert(e.currentTarget.checked)} />
        <span>Get a certificate, so browsers show no warning</span>
      </label>
      {cert && !askKey && (
        <p class="muted">
          A saved Cloudflare key covers this name.{" "}
          <button type="button" class="btn-link" onClick={() => setOwnKey(true)}>Use a different key</button>
        </p>
      )}
      {askKey && (
        <>
          <label class="field">
            <span>Cloudflare API key</span>
            <input type="password" autoComplete="off" autoCapitalize="off" spellcheck={false} value={token} placeholder="Leave empty to try the keys you already saved" onInput={(e) => setToken(e.currentTarget.value)} />
            <small class="muted">
              Create one at{" "}
              <a href="https://dash.cloudflare.com/profile/api-tokens" target="_blank" rel="noreferrer noopener">Cloudflare</a>{" "}
              with Zone: Read and DNS: Edit for this domain. It is tested with a small record that is removed again, and kept only if it works.
            </small>
          </label>
          <PickButton set={setToken} />
        </>
      )}
      {!first && (
        <label class="check">
          <input type="checkbox" checked={devices} onChange={(e) => setDevices(e.currentTarget.checked)} />
          <span>Give your devices names in it too</span>
        </label>
      )}
      <Status error={error} note={note} />
      <div class="btn-row">
        <button class="btn secondary" type="button" disabled={busy} onClick={() => close()}>Cancel</button>
        <button class={same ? "btn secondary" : "btn"} type="submit" disabled={busy || !clean(domain)}>
          {busy ? "Working…" : same ? `Make ${clean(domain)} anyway` : "Make private domain"}
        </button>
      </div>
    </form>
  );
}

/** OpsDesk's own "Put a site online" form. It never switches public access on. */
function OnlineStep({ close }: { close: (v?: void) => void }) {
  const [view, setView] = useState<OnlineViewData | null>(null);
  const [error, setError] = useState("");
  const [attempt, setAttempt] = useState(0);
  const [warnings, setWarnings] = useState<string[]>([]);
  // The form closes itself after saving; a warning keeps the window open to be read.
  const held = useRef(false);
  useEffect(() => {
    setError("");
    read<OnlineViewData>("online.view").then(setView, (e) => setError(errMessage(e)));
  }, [attempt]);
  if (warnings.length) {
    return (
      <>
        {warnings.map((w) => <p key={w}>{w}</p>)}
        <div class="btn-row"><button type="button" class="btn" onClick={() => close()}>OK</button></div>
      </>
    );
  }
  if (error) {
    return (
      <p class="error" role="alert">
        {error} <button type="button" class="btn-link" onClick={() => setAttempt((n) => n + 1)}>Try again</button>
      </p>
    );
  }
  if (!view) return <Skeleton rows={4} label="Reading Online" />;
  return (
    <OnlineForm
      view={view}
      close={() => !held.current && close()}
      saved={(r, summary) => {
        domainsChanged();
        navigate("/network/domains/online");
        if (r.warnings?.length) {
          held.current = true;
          setWarnings([summary, ...r.warnings]);
        }
      }}
    />
  );
}

function AddWindow({ start, domain, close }: { start: Step; domain: string; close: (v?: void) => void }) {
  const [step, setStep] = useState<Step>(start);
  const data = useDomains();
  const { network } = useNetwork();
  const [record, setRecord] = useState(domain);
  const [turning, setTurning] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => void loadNetwork(), []);

  const privateNames = (data.domains ?? []).map((d) => d.zone);
  const publicNames = (data.zones ?? []).map((z) => z.name).sort();
  const editable = (data.zones ?? []).filter((z) => z.can_edit !== false).map((z) => z.name).sort();
  const none: Record<Kind, boolean> = { private: !!data.domains && !privateNames.length, public: !!data.zones && !publicNames.length };
  const loaded = !!data.domains && (!!data.zones || !!data.zonesError);
  // Without a domain of the kind it needs, a choice leads to making one.
  const needs = CHOICES.find((c) => c.id === step)?.needs;
  const lead: Kind | "" = needs && none[needs] ? needs : "";
  const shown: Step = lead || step;
  const back: Step | "" = shown === "choose" ? "" : step === "private" || step === "public" ? "domain" : "choose";

  async function turnOn() {
    setTurning(true);
    setError("");
    try {
      await op("dns.zone_enable", { zone: network?.dns.internal.zone || privateNames[0] });
      domainsChanged();
    } catch (e) {
      setError(errMessage(e));
    } finally {
      setTurning(false);
    }
  }

  function body() {
    if (shown === "choose") {
      return (
        <ul class="dom-choices">
          {CHOICES.map((c) => (
            <li key={c.id}>
              <button type="button" onClick={() => setStep(c.id)}>
                <strong>{c.title}</strong>
                <small>
                  {c.says}
                  {c.needs && none[c.needs] && ` You have no ${c.needs} domain yet, so this starts there.`}
                </small>
              </button>
            </li>
          ))}
        </ul>
      );
    }
    if (shown === "domain") {
      return (
        <ul class="dom-choices">
          {(["private", "public"] as Kind[]).map((k) => (
            <li key={k}>
              <button type="button" onClick={() => setStep(k)}>
                <strong>{KIND[k].title}</strong>
                <small>{KIND[k].says}</small>
              </button>
            </li>
          ))}
        </ul>
      );
    }
    if (shown === "online") return <OnlineStep close={close} />;
    if (shown === "public") {
      return (
        <>
          {lead && <p>You have no public domain yet. Connect one first.</p>}
          <p class="muted">
            <strong>Public.</strong> {KIND.public.says} They are kept at Cloudflare: a key from there lets OpsDesk show your domains and change their records.
          </p>
          <KeyForm
            mode={{ kind: "add" }}
            onBack={close}
            onDone={async () => {
              domainsChanged();
              close();
              navigate("/network/domains");
            }}
          />
        </>
      );
    }
    if (!loaded) return data.domainsError ? <p class="error" role="alert">{data.domainsError}</p> : <Skeleton rows={3} label="Reading your domains" />;
    if (shown === "private") {
      return (
        <>
          {lead && <p>You have no private domain yet. Make one first.</p>}
          <PrivateForm publicNames={publicNames} privateNames={privateNames} data={data} close={close} />
        </>
      );
    }
    if (shown === "name") {
      if (!network) return <Skeleton rows={3} label="Reading private names" />;
      if (!data.enabled && !network.dns.internal.enabled) {
        return (
          <>
            <p>Private names are turned off.</p>
            {error && <p class="error" role="alert">{error}</p>}
            <div class="btn-row">
              <button type="button" class="btn" disabled={turning} onClick={() => void turnOn()}>{turning ? "Working…" : "Turn them on"}</button>
            </div>
          </>
        );
      }
      return (
        <NameForm
          zone={privateNames.includes(domain) ? domain : privateNames[0]}
          zones={privateNames}
          close={close}
          onSaved={(_message, zone) => {
            domainsChanged();
            navigate(domainHref(zone, "names"));
          }}
        />
      );
    }
    if (data.zonesError) return <p class="error" role="alert">{data.zonesError}</p>;
    if (!editable.length) return <p>Your Cloudflare keys can only read. Add a key with DNS: Edit, under Cloudflare keys on the Domains page.</p>;
    const zone = editable.includes(record) ? record : editable[0];
    return (
      <>
        <label class="field">
          <span>Public domain</span>
          <select value={zone} onChange={(e) => setRecord(e.currentTarget.value)}>
            {editable.map((z) => <option key={z} value={z}>{z}</option>)}
          </select>
        </label>
        <RecordForm
          key={zone}
          zone={zone}
          mode="create"
          close={close}
          onSaved={() => {
            domainsChanged();
            navigate(domainHref(zone, "records"));
          }}
        />
      </>
    );
  }

  const title =
    shown === "private" || shown === "public" ? KIND[shown].make : CHOICES.find((c) => c.id === shown)?.title ?? "What do you want to do?";
  return (
    <div class="dom-win dom-add">
      {back && <button type="button" class="btn-link dom-backbtn" onClick={() => setStep(back)}>Back</button>}
      <h3>{title}</h3>
      {body()}
    </div>
  );
}

/** `domain` is chosen already in the form; without it, the one whose page is open. */
export function openAdd(step: Step = "choose", domain = "") {
  const here = /^\/network\/domains\/([^/]+)/.exec(currentPath())?.[1] ?? "";
  const chosen = domain || decode(here);
  return ask<void>("Add", (close) => (
    <div class="web"><AddWindow start={step} domain={chosen} close={close} /></div>
  ));
}
