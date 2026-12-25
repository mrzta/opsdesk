import { useState } from "preact/hooks";
import { call } from "../../../src/api";
import { usePart } from "../../../src/settings-store";
import { useHost } from "../../bridge";
import { errText } from "../../pieces";

type WebInterface = { on: boolean; password_sign_in: boolean; needs_code: boolean; command: string };

export function WebInterfacePart() {
  const host = useHost();
  const phone = host.kind === "phone";
  const { data, error, reload } = usePart<WebInterface>("web_interface.get");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState("");
  async function set(on: boolean) {
    setBusy(true); setActionError("");
    try {
      await call("web_interface.set", on ? { on } : { on, password, code });
      setPassword(""); setCode("");
      reload();
    } catch (e) {
      setActionError(errText(e));
    } finally {
      setBusy(false);
    }
  }
  if (error) return <><h2 class="ph-section">Web interface</h2><p class="dk-err" role="alert">{error}</p></>;
  if (!data) return <><h2 class="ph-section">Web interface</h2><p class="dk-muted" role="status">Loading…</p></>;
  return (
    <div class="st-detail-inner">
      <div class="st-head"><h2 class="ph-section">Web interface</h2><span class={`st-pill ${data.on ? "good" : "idle"}`}>{data.on ? "On" : "Off"}</span></div>
      {actionError && <p class="dk-err" role="alert">{actionError}</p>}
      <section class="st-section">
        <h3>What it does</h3>
        <p>This is OpsDesk in a web browser. Switched off, its pages only say that it is off. This app keeps working.</p>
        <p class="dk-muted">Also still working: sign-in, the API and connected apps, invites, alert links, and sites you put online.</p>
        {!phone && <p class="st-note warn">Phones have no app, so OpsDesk cannot be managed from a phone while it is off.</p>}
        <p class="dk-muted">To get it back, switch it on here, or run this on the server:</p>
        <code class="st-command">{data.command}</code>
      </section>
      {!data.on ? (
        <div class="st-actions"><button type="button" class="dk-btn primary" disabled={busy} onClick={() => void set(true)}>Switch on</button></div>
      ) : !data.password_sign_in ? (
        <p class="dk-muted">Password sign-in is off on this server, so the web interface stays on.</p>
      ) : (
        <form class="st-section st-form" onSubmit={(e) => { e.preventDefault(); void set(false); }}>
          <h3>Switch it off</h3>
          <div class="st-fields">
            <label class="dk-field"><span>Your password</span><input type="password" autoComplete="current-password" required value={password} onInput={(e) => setPassword(e.currentTarget.value)} /></label>
            {data.needs_code && <label class="dk-field"><span>Two-factor code</span><input autoComplete="one-time-code" required value={code} onInput={(e) => setCode(e.currentTarget.value)} /></label>}
          </div>
          <div class="st-actions"><button type="submit" class="dk-btn danger" disabled={busy}>{busy ? "Working…" : "Switch off"}</button></div>
        </form>
      )}
    </div>
  );
}
