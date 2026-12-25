// A private domain's certificate: state, renewal, key and download. The Cloudflare key is kept here,
// because proving the domain is what it is for.
import { PickButton } from "../../vault/pick-button";
import { useState } from "preact/hooks";
import { ago } from "../../../format";
import { startTask } from "../../../progress";
import { St } from "../../dash/bits";
import { Confirm, op, Status, useAction } from "../common";
import { certState, type DomainInfo } from "./data";

function saveFile(name: string, text: string, type: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}

async function getCertificate(zone: string) {
  const t = startTask(`Certificate for ${zone}`, { detail: "Asking Let's Encrypt. This can take a few minutes." });
  try {
    const r = await op<{ changed: boolean }>("domains.certificate", { domain: zone }, true);
    t.finish(r.changed ? `${zone} has a new certificate` : `The certificate for ${zone} is not due yet`);
    return r;
  } catch (e) {
    t.remove();
    throw e;
  }
}

export function CertificateTab({ domain: d, onReload }: { domain: DomainInfo; onReload: () => Promise<void> | void }) {
  const [keyOpen, setKeyOpen] = useState(false);
  const [token, setToken] = useState("");
  const base = useAction();
  const act = {
    ...base,
    run: <T,>(fn: () => Promise<T>, done?: (r: T) => string) =>
      base.run(async () => {
        const r = await fn();
        await onReload();
        return r;
      }, done),
  };
  const st = certState(d);
  const real = d.present && !d.self_signed;

  async function files() {
    const r = await act.run(
      async () => {
        const got = await op<{ certificate: string; private_key: string }>("domains.certificate_files", { domain: d.zone });
        saveFile(`${d.zone}.crt`, got.certificate, "application/x-pem-file");
        saveFile(`${d.zone}.key`, got.private_key, "application/x-pem-file");
        return got;
      },
      () => "Two files saved: the certificate and its private key. Keep the key private.",
    );
    return r;
  }

  return (
    <section class="pn dom-panel" aria-label={`Certificate for ${d.zone}`}>
      <div class="pn-h">
        <h2 class="ph-section">Certificate</h2>
        <span class="s">So browsers show no warning on these names</span>
        {d.main && <span class="s">Main domain</span>}
        <St tone={st.tone}>{st.label}</St>
      </div>
      <div class="facts">
        <div class="fact"><span>Certificate for</span><span class="mono">{real ? `*.${d.zone}` : "—"}</span></div>
        <div class="fact"><span>Valid until</span><span class="num">{real && d.not_after_epoch ? new Date(d.not_after_epoch * 1000).toLocaleDateString() : "—"}</span></div>
        <div class="fact"><span>Renews by itself</span><span>{d.has_key ? "Yes, before it ends" : "No, it has no key"}</span></div>
        <div class="fact"><span>Last check</span><span>{d.last_renew.at ? ago(d.last_renew.at) : "Never"}</span></div>
      </div>
      {d.last_renew.ok === false && <p class="error pb" role="alert">{d.last_renew.detail}</p>}
      <div class="pb">
        <div class="btn-row">
          {d.has_key && (
            <button
              type="button"
              class="btn secondary"
              disabled={act.busy}
              onClick={() => void act.run(() => getCertificate(d.zone), () => `${d.zone} is up to date.`)}
            >
              {real ? "Renew now" : "Get certificate"}
            </button>
          )}
          <button type="button" class="btn secondary" aria-expanded={keyOpen} onClick={() => setKeyOpen(!keyOpen)}>
            {d.has_key ? "Change key" : "Add key"}
          </button>
          {real && (
            <Confirm
              label="Download"
              title={`Download the certificate for ${d.zone}?`}
              confirmLabel="Download"
              secondary
              busy={act.busy}
              onConfirm={async () => {
                await files();
              }}
            >
              You get the certificate and its private key, to use on another machine. Anyone with the key can pose as this domain.
            </Confirm>
          )}
        </div>
        {keyOpen && (
          <form
            class="net-form dom-keyform"
            autoComplete="off"
            onSubmit={async (e) => {
              e.preventDefault();
              const sending = token;
              setToken("");
              const r = await act.run(
                () => op("domains.set_key", { domain: d.zone, token: sending }),
                () => "The key works and is saved.",
              );
              if (r) setKeyOpen(false);
            }}
          >
            <label class="field">
              <span>{d.has_key ? "New Cloudflare API key" : "Cloudflare API key"}</span>
              <input
                type="password"
                autoComplete="off"
                autoCapitalize="off"
                spellcheck={false}
                value={token}
                onInput={(e) => setToken(e.currentTarget.value)}
              />
              <small class="muted">Needs Zone: Read and DNS: Edit for {d.zone}. The old key stays if this one doesn't work. It is tested before saving and never shown again.</small>
            </label>
            <PickButton set={setToken} />
            <div class="btn-row">
              <button type="button" class="btn secondary" disabled={act.busy} onClick={() => { setToken(""); setKeyOpen(false); }}>
                Cancel
              </button>
              <button type="submit" class="btn" disabled={act.busy || !token.trim()}>
                {act.busy ? "Testing…" : "Test and save"}
              </button>
            </div>
          </form>
        )}
      </div>
      <div class="pb"><Status error={act.error} note={act.note} /></div>
    </section>
  );
}

