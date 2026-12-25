// Settings → Certificate: the certificate, renew now, and its renewal settings. The Cloudflare
// token is write-only: the page only knows whether one is set.
import { PickButton } from "../vault/pick-button";
import { useState } from "preact/hooks";
import { ago } from "../../format";
import { usePart } from "../../settings-store";
import { useTick } from "../../store";
import type { CertificatePart } from "../../types";
import { Crumbs, Pill, Status, op, useSettingsAction } from "./common";
import { Skeleton } from "../../ui";
import { ask } from "../../modal";

export function CertificateView() {
  const { data: c, error, reload } = usePart<CertificatePart>("settings.certificate");
  const act = useSettingsAction(reload);
  const [email, setEmail] = useState<string | null>(null);
  const [token, setToken] = useState("");
  useTick(60);
  if (error) return <p class="error" role="alert">{error}</p>;
  if (!c) return <Skeleton />;
  const shownEmail = email ?? c.email ?? "";
  return (
    <>
      <Crumbs here="Certificate" />
      <div class="head">
        <h2 class="ph-section">Certificate</h2>
        <Pill state={c.state} />
      </div>
      <Status error={act.error} note={act.note} />
      <section class="card flow" aria-labelledby="certNow">
        <h2 id="certNow">This server's certificate</h2>
        {c.present ? (
          <dl>
            <dt>For</dt><dd class="mono">{c.zone || c.subject}</dd>
            <dt>Issued by</dt><dd>{c.issuer}</dd>
            <dt>Valid until</dt><dd>{c.not_after ? new Date(c.not_after * 1000).toLocaleDateString() : "?"}</dd>
            {c.last_renew?.at ? <><dt>Last check</dt><dd>{ago(c.last_renew.at)}{c.last_renew.ok === false ? ` (failed: ${c.last_renew.detail ?? ""})` : /not due/.test(c.last_renew.detail ?? "") ? ", not due for renewal yet" : ", renewed"}</dd></> : null}
          </dl>
        ) : (
          <p class="muted">{c.error || "No certificate yet."}</p>
        )}
        <div>
          <button type="button" class="btn secondary" disabled={act.busy} onClick={async () => {
            const yes = await ask<boolean>("Renew the certificate now?", (close) => (
              <div>
                <p>Renewal can briefly affect HTTPS access.</p>
                <div class="btn-row">
                  <button type="button" class="btn danger" onClick={() => close(true)}>Renew</button>
                  <button type="button" class="btn secondary" onClick={() => close()}>Cancel</button>
                </div>
              </div>
            ));
            if (yes) await act.run(() => op("server.cert_renew"), () => "Renewal finished.");
          }}>
            {act.busy ? "Working…" : "Renew now"}
          </button>
        </div>
      </section>
      <p><a href="/app/network/domains">Domains, private names and certificates →</a></p>
      <form
        class="card flow"
        aria-labelledby="certSet"
        onSubmit={(e) => {
          e.preventDefault();
          const sentToken = token;
          void act.run(async () => {
            const r = await op<{ token_configured: boolean; token_tested: boolean; token_ok: boolean; token_detail: string }>(
              "server.cert_settings_save",
              { email: shownEmail, ...(sentToken ? { token: sentToken } : {}) },
            );
            setToken("");
            if (r.token_tested && !r.token_ok) {
              reload();
              throw new Error(r.token_detail ? `Saved, but the token did not work: ${r.token_detail}` : "Saved, but the token did not work.");
            }
            return r;
          }, (r) => (r.token_tested ? "Saved. The token works." : "Saved."));
        }}
      >
        <h2 id="certSet">Renewal settings</h2>
        <label class="field"><span>Email for Let's Encrypt</span>
          <input id="certEmail" type="email" autoComplete="off" value={shownEmail} onInput={(e) => setEmail((e.target as HTMLInputElement).value)} />
        </label>
        <label class="field"><span>Cloudflare API token</span>
          <input id="certToken" type="password" autoComplete="off" placeholder={c.has_token ? "Set: leave empty to keep it" : "Not set"} value={token} onInput={(e) => setToken((e.target as HTMLInputElement).value)} />
          <span class="sub">Needs DNS edit rights on the zone. It's stored on the server and never shown again.</span>
        </label>
        <PickButton set={setToken} />
        {c.token_error && c.has_token && <p class="error" role="alert">{c.token_error}</p>}
        <div class="btn-row">
          <button class="btn" type="submit" disabled={act.busy}>Save</button>
          {c.has_token && (
            <>
              <button
                type="button"
                class="btn secondary"
                disabled={act.busy}
                onClick={() =>
                  act.run(async () => {
                    const r = await op<{ ok: boolean; detail: string }>("server.cert_token_test");
                    if (!r.ok) throw new Error(r.detail ? `The token did not work: ${r.detail}` : "The token did not work.");
                    return r;
                  }, () => "The token works.")
                }
              >Test the token</button>
              <button type="button" class="btn secondary" disabled={act.busy} onClick={async () => {
                const yes = await ask<boolean>("Remove the saved token?", (close) => (
                  <div>
                    <p>Without it this server's certificate can no longer renew by itself.</p>
                    <div class="btn-row">
                      <button type="button" class="btn danger" onClick={() => close(true)}>Remove</button>
                      <button type="button" class="btn secondary" onClick={() => close()}>Cancel</button>
                    </div>
                  </div>
                ));
                if (yes) await act.run(() => op("server.cert_settings_save", { email: shownEmail, clear_token: true }), () => "Token removed.");
              }}>Remove the token</button>
            </>
          )}
        </div>
      </form>
    </>
  );
}
