import { PickButton } from "../../../src/views/vault/pick-button";
import { useEffect, useState } from "preact/hooks";
import { call, read } from "../../../src/api";
import { ask } from "../../../src/modal";
import { loadAlerts, useAlerts, useTick } from "../../../src/store";
import { loadSettings, usePart, useSettings } from "../../../src/settings-store";
import type { AlertHost, CertificatePart as CertificateData, RulesForm } from "../../../src/types";
import { errText } from "../../pieces";
import { openPage } from "../../nav";
import { sentence, useRules, type Rule, type Suggestion } from "../../../src/views/healing/data";
import { RuleForm } from "../../../src/views/healing/form";
import { ago } from "../../../src/format";

/** The rule window is the web interface's own, so it keeps that styling. */
const askRule = (start: Partial<Rule> = {}, title = "New rule") =>
  ask<boolean>(title, (close) => <div class="web"><RuleForm start={start} close={close} /></div>);

export function HealingPart() {
  const { rules, error: readError, load } = useRules();
  const [offers, setOffers] = useState<Suggestion[] | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const count = rules?.length;
  useEffect(() => {
    if (count === undefined) return;
    void read<{ suggestions: Suggestion[] }>("healing.suggest").then((r) => setOffers(r.suggestions), (e) => setError(errText(e)));
  }, [count]);
  async function act(id: string, input: Record<string, unknown>, label: string) {
    setBusy(label);
    setError("");
    try { await call(id, input); await load(); } catch (e) { setError(errText(e)); } finally { setBusy(""); }
  }
  async function tryRule(r: Rule) {
    const yes = await ask<boolean>("Try the fix now", (close) => (
      <div class="dk-form"><p>{r.fix === "clean" ? `Clear old Docker images on ${r.server}?` : `Restart ${r.name} on ${r.server} and check that it comes back?`}</p><div class="dk-actions"><button type="button" class="dk-btn danger" onClick={() => close(true)}>{r.fix === "clean" ? "Clear now" : "Restart now"}</button><button type="button" class="dk-btn" onClick={() => close()}>Cancel</button></div></div>
    ));
    if (yes) await act("healing.try", { rule_id: r.id }, "Trying");
  }
  async function removeRule(r: Rule) {
    const yes = await ask<boolean>("Remove this rule?", (close) => (
      <div class="dk-form"><p>{r.subject}</p><div class="dk-actions"><button type="button" class="dk-btn danger" onClick={() => close(true)}>Remove</button><button type="button" class="dk-btn" onClick={() => close()}>Cancel</button></div></div>
    ));
    if (yes) await act("healing.remove", { rule_id: r.id }, "Removing");
  }
  async function add(s: Suggestion) {
    await act("healing.save", { kind: s.kind, target: s.target, host_id: s.host_id, fix: s.fix, name: s.name, minutes: 2, pct: 90 }, "Adding");
  }
  async function addAll() {
    if (!offers?.length) return;
    setBusy("Adding");
    setError("");
    try {
      await Promise.all(offers.map((s) => call("healing.save", { kind: s.kind, target: s.target, host_id: s.host_id, fix: s.fix, name: s.name, minutes: 2, pct: 90 })));
      await load();
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy("");
    }
  }
  return (
    <div class="st-detail-inner">
      <div class="st-head"><h2 class="ph-section">Self-healing</h2><button type="button" class="dk-btn" onClick={async () => (await askRule()) && void load()}>New rule</button></div>
      {(error || readError) && <p class="dk-err" role="alert">{error || readError}</p>}
      {!rules && !readError && <p class="dk-muted" role="status">Loading…</p>}
      {rules && (
        <section class="st-section" aria-labelledby="st-heal-rules">
          <h3 id="st-heal-rules">Your rules</h3>
          {!rules.length ? <p class="dk-muted">No rules yet. Turn on a suggestion or make one.</p> : (
            <div class="st-table">{rules.map((r) => (
              <div class="st-rule" key={r.id}>
                <div class="st-ruletext"><strong>{r.subject}</strong><small>{r.stopped ? "You stopped it yourself, so this rule waits." : `${sentence(r)}${r.last ? ` ${r.last.text}` : ""}`}</small></div>
                <button type="button" class="dk-btn" disabled={!!busy} onClick={async () => (await askRule(r, "Change this rule")) && void load()}>Edit</button>
                <button type="button" class="dk-btn" disabled={!!busy} onClick={() => void tryRule(r)}>Try now</button>
                <button type="button" class="dk-btn" disabled={!!busy} onClick={() => void removeRule(r)}>Remove</button>
                <label class="st-switch st-rule-switch">
                  <span class="sr-only">Rule for {r.subject}</span>
                  <input type="checkbox" role="switch" checked={r.enabled} disabled={!!busy} onChange={(e) => void act("healing.switch", { rule_id: r.id, on: e.currentTarget.checked }, "Saving")} />
                </label>
              </div>
            ))}</div>
          )}
        </section>
      )}
      {offers && (
        <section class="st-section" aria-labelledby="st-heal-suggest">
          <div class="st-section-head"><h3 id="st-heal-suggest">Suggestions</h3>{offers.length > 1 && <button type="button" class="dk-btn" disabled={!!busy} onClick={() => void addAll()}>Turn all on</button>}</div>
          {!offers.length ? <p class="dk-muted">Nothing more to suggest.</p> : <div class="st-table">{offers.map((s) => (
            <div class="st-rowline" key={`${s.kind}:${s.host_id}:${s.target}`}><div><strong>{s.subject}</strong><small>{sentence(s)}</small></div><button type="button" class="dk-btn" disabled={!!busy} onClick={() => void add(s)}>Turn on</button></div>
          ))}</div>}
        </section>
      )}
    </div>
  );
}

export function CertificatePart() {
  const { data: c, error, reload } = usePart<CertificateData>("settings.certificate");
  const [email, setEmail] = useState("");
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [actionError, setActionError] = useState("");
  useTick(60);
  useEffect(() => { if (c?.email) setEmail(c.email); }, [c?.email]);
  async function run(op: string, input: Record<string, unknown> = {}, done = "Saved.") {
    setBusy(true); setActionError(""); setMessage("");
    try {
      const r = await call<{ ok?: boolean; detail?: string; token_tested?: boolean; token_ok?: boolean; token_detail?: string }>(op, input);
      if (op === "server.cert_settings_save" && "token" in input) setToken("");
      await reload();
      await loadSettings();
      if (op === "server.cert_token_test" && !r.ok) {
        throw new Error(r.detail ? `The token did not work: ${r.detail}` : "The token did not work.");
      }
      if (op === "server.cert_settings_save" && r.token_tested && !r.token_ok) {
        throw new Error(r.token_detail ? `Saved, but the token did not work: ${r.token_detail}` : "Saved, but the token did not work.");
      }
      setMessage(op === "server.cert_settings_save" && r.token_tested ? "Saved. The token works." : done);
    } catch (e) { setActionError(errText(e)); } finally { setBusy(false); }
  }
  async function renew() {
    const yes = await ask<boolean>("Renew the certificate now?", (close) => <div class="dk-form"><p>Renewal can briefly affect HTTPS access.</p><div class="dk-actions"><button type="button" class="dk-btn danger" onClick={() => close(true)}>Renew</button><button type="button" class="dk-btn" onClick={() => close()}>Cancel</button></div></div>);
    if (yes) await run("server.cert_renew", {}, "Renewal finished.");
  }
  async function removeToken() {
    const yes = await ask<boolean>("Remove the saved token?", (close) => <div class="dk-form"><p>Without it this server's certificate can no longer renew by itself.</p><div class="dk-actions"><button type="button" class="dk-btn danger" onClick={() => close(true)}>Remove</button><button type="button" class="dk-btn" onClick={() => close()}>Cancel</button></div></div>);
    if (yes) await run("server.cert_settings_save", { email, clear_token: true }, "Token removed.");
  }
  if (error) return <><h2 class="ph-section">Certificate</h2><p class="dk-err" role="alert">{error}</p></>;
  if (!c) return <><h2 class="ph-section">Certificate</h2><p class="dk-muted" role="status">Loading…</p></>;
  return (
    <div class="st-detail-inner">
      <div class="st-head"><h2 class="ph-section">Certificate</h2><span class={`st-pill ${c.state.tone}`}>{c.state.label}</span></div>
      {actionError ? <p class="dk-err" role="alert">{actionError}</p> : message ? <p class="st-note" role="status">{message}</p> : null}
      <section class="st-section"><h3>This server's certificate</h3><dl class="st-details"><dt>For</dt><dd>{c.zone || c.subject || "Unknown"}</dd><dt>Issued by</dt><dd>{c.issuer || "Unknown"}</dd><dt>Valid until</dt><dd>{c.not_after ? new Date(c.not_after * 1000).toLocaleDateString() : "Unknown"}</dd>{c.last_renew?.at && <><dt>Last check</dt><dd>{ago(c.last_renew.at)}{c.last_renew.ok === false ? ` (failed: ${c.last_renew.detail ?? ""})` : /not due/.test(c.last_renew.detail ?? "") ? ", not due for renewal yet" : ", renewed"}</dd></>}{c.error && <><dt>Certificate check</dt><dd>{c.error}</dd></>}</dl><button type="button" class="dk-btn" disabled={busy} onClick={() => void renew()}>{busy ? "Working…" : "Renew now"}</button></section>
      <button type="button" class="dk-link" onClick={() => openPage("/network/domains")}>Domains, internal names and certificates</button>
      <form class="st-section st-form" onSubmit={(e) => { e.preventDefault(); void run("server.cert_settings_save", { email, ...(token ? { token } : {}) }); }}>
        <h3>Renewal settings</h3>
        <label class="dk-field"><span>Email for Let's Encrypt</span><input type="email" value={email} onInput={(e) => setEmail(e.currentTarget.value)} /></label>
        <label class="dk-field"><span>Cloudflare API token</span><input type="password" value={token} placeholder={c.has_token ? "Set; leave empty to keep it" : "Not set"} onInput={(e) => setToken(e.currentTarget.value)} /></label><PickButton set={setToken} />
        {c.token_error && c.has_token && <p class="dk-err" role="alert">{c.token_error}</p>}
        <div class="st-actions"><button type="submit" class="dk-btn primary" disabled={busy}>Save</button>{c.has_token && <><button type="button" class="dk-btn" disabled={busy} onClick={() => void run("server.cert_token_test", {}, "The token works.")}>Test token</button><button type="button" class="dk-btn danger" disabled={busy} onClick={() => void removeToken()}>Remove token</button></>}</div>
      </form>
    </div>
  );
}

export function IntegrationsPart() {
  const { settings } = useSettings();
  const [data, setData] = useState<{ registry: { id: string; name: string }[]; aiKey: boolean } | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    Promise.all([read<{ connections: { id: string; name: string }[] }>("registry.connections"), read<{ settings: { key_set: boolean } }>("ai.settings")])
      .then(([r, a]) => setData({ registry: r.connections, aiKey: !!a.settings.key_set }), (e) => setError(errText(e)));
  }, []);
  const state = settings?.parts.find((p) => p.id === "integrations")?.state;
  return (
    <div class="st-detail-inner">
      <div class="st-head"><h2 class="ph-section">Integrations</h2>{state && <span class={`st-pill ${state.tone}`}>{state.label}</span>}</div>
      {error && <p class="dk-err" role="alert">{error}</p>}
      {!data && !error && <p class="dk-muted" role="status">Loading…</p>}
      {data && <div class="st-table">
        <button type="button" class="st-rowline" onClick={() => openPage("/apps/registries")}><div><strong>Container registries</strong><small>{data.registry.length ? `${data.registry.length} connection${data.registry.length === 1 ? "" : "s"}: ${data.registry.map((c) => c.name).join(", ")}` : "No connections yet."}</small></div><span class="dk-link">Open</span></button>
        <button type="button" class="st-rowline" onClick={() => openPage("/settings/integrations/ai")}><div><strong>AI assistant</strong><small>{data.aiKey ? "API key saved." : "No API key saved yet."}</small></div><span class="dk-link">Open</span></button>
        <button type="button" class="st-rowline" onClick={() => openPage("/files/s3")}><div><strong>Cloud storage (S3)</strong><small>Managed under Files.</small></div><span class="dk-link">Open</span></button>
      </div>}
    </div>
  );
}

export function VersionPart() {
  const { settings, version } = useSettings();
  const [overview, setOverview] = useState<{ installed: string; check: { update_available?: boolean; latest?: { version: string }; checked_at?: number; error?: string; newer?: unknown[]; command?: string } } | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  function loadOverview() {
    setError("");
    void read<typeof overview>("updates.overview").then(
      (r) => { setOverview(r); setError(""); },
      (e) => setError(errText(e)),
    );
  }
  useEffect(loadOverview, [version]);
  useTick(30);
  async function check() {
    setBusy(true); setError("");
    try { await call("updates.check"); const r = await read<typeof overview>("updates.overview"); setOverview(r); setError(""); } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  const state = settings?.parts.find((p) => p.id === "version")?.state;
  if (!overview) return (
    <div class="st-detail-inner">
      <div class="st-head"><h2 class="ph-section">OpsDesk server version</h2>{state && <span class={`st-pill ${state.tone}`}>{state.label}</span>}</div>
      {error ? <p class="dk-err" role="alert">{error}{" "}<button type="button" class="dk-link" onClick={() => void loadOverview()}>Try again</button></p> : <p class="dk-muted" role="status">Loading…</p>}
    </div>
  );
  const latest = overview.check.latest?.version;
  return (
    <div class="st-detail-inner">
      <div class="st-head"><h2 class="ph-section">OpsDesk server version</h2>{state && <span class={`st-pill ${state.tone}`}>{state.label}</span>}</div>
      {error && <p class="dk-err" role="alert">{error}{" "}<button type="button" class="dk-link" onClick={() => void check()}>Try again</button></p>}
      <section class="st-section"><h3>Running {overview.installed}</h3>{overview.check.update_available && latest ? <><p>{latest} is available.</p><p class="dk-muted">OpsDesk runs in Docker. Update on the server with:</p><code class="st-command">{overview.check.command || "docker compose pull && docker compose up -d"}</code></> : overview.check.error ? <p class="dk-muted">Could not check for updates{overview.check.checked_at ? `, last tried ${new Date(overview.check.checked_at * 1000).toLocaleString()}` : ""}.</p> : <p class="dk-muted">Up to date{overview.check.checked_at ? `, checked ${new Date(overview.check.checked_at * 1000).toLocaleString()}` : ""}.</p>}{overview.check.error && <p class="dk-err" role="alert">Last check failed: {overview.check.error}</p>}<button type="button" class="dk-btn" disabled={busy} onClick={() => void check()}>{busy ? "Checking…" : "Check now"}</button></section>
    </div>
  );
}

export function DeviceRulesPart() {
  const { alerts, error } = useAlerts();
  const [selected, setSelected] = useState("");
  useTick(60);
  if (!alerts) {
    return (
      <div class="st-detail-inner">
        <div class="st-head"><h2 class="ph-section">Device rules</h2></div>
        {error ? <p class="dk-err" role="alert">{error}{" "}<button type="button" class="dk-link" onClick={() => void loadAlerts()}>Try again</button></p> : <p class="dk-muted" role="status">Loading…</p>}
      </div>
    );
  }
  const active = selected || alerts.hosts[0]?.id || "";
  const host = alerts.hosts.find((h) => h.id === active);
  return (
    <div class="st-detail-inner">
      <div class="st-head"><h2 class="ph-section">Device rules</h2><span class="st-pill idle">{alerts.overrides.length} custom</span></div>
      {error && <p class="dk-err" role="alert">{error}{" "}<button type="button" class="dk-link" onClick={() => void loadAlerts()}>Try again</button></p>}
      <div class="st-device-layout">
        <div class="st-devices" aria-label="Servers">{alerts.hosts.map((h) => <button type="button" key={h.id} class={`st-row${h.id === active ? " on" : ""}`} onClick={() => setSelected(h.id)}><span class="st-rowtext"><strong>{h.name}</strong><small>{h.paused_until ? "Alerts paused" : h.overrides.length ? "Custom limits" : "Default limits"}</small></span></button>)}</div>
        <div class="st-device-detail">{host ? <HostRules key={host.id} host={host} /> : <p class="dk-muted">No monitored servers.</p>}</div>
      </div>
    </div>
  );
}

function HostRules({ host }: { host: AlertHost }) {
  const [rules, setRules] = useState<RulesForm>({ ...host.rules });
  const rulesKey = JSON.stringify(host.rules);
  useEffect(() => { setRules({ ...host.rules }); }, [rulesKey]);
  const [minutes, setMinutes] = useState("60");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  async function run(op: string, input: Record<string, unknown>, done: string) {
    setBusy(true); setError(""); setNote("");
    try { await call(op, input); await loadAlerts(); setNote(done); } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  async function pause() {
    const yes = await ask<boolean>("Pause alerts?", (close) => <div class="dk-form"><p>Pause alerts for {host.name} for {minutes === "60" ? "1 hour" : minutes === "240" ? "4 hours" : minutes === "1440" ? "1 day" : "1 week"}.</p><div class="dk-actions"><button type="button" class="dk-btn danger" onClick={() => close(true)}>Pause</button><button type="button" class="dk-btn" onClick={() => close()}>Cancel</button></div></div>);
    if (yes) await run("machines.snooze", { host_id: host.id, minutes, reason }, "Alerts paused.");
  }
  const set = (key: string, value: string) => setRules((now) => ({ ...now, [key]: value }));
  const fields: [string, string][] = [["cpu", "CPU above (%)"], ["cpu_for", "CPU for (minutes)"], ["mem", "Memory above (%)"], ["mem_for", "Memory for (minutes)"], ["disk_warn", "Disk warning (%)"], ["disk_critical", "Disk critical (%)"], ["unreachable_for", "Unreachable (minutes)"]];
  return (
    <div>
      <p class="dk-muted">{host.overrides.length ? `Differs from defaults: ${host.overrides.join(", ")}.` : "Uses the default limits."}</p>
      <button type="button" class="dk-link" onClick={() => openPage("/settings/alerts")}>Change the default limits</button>
      <form class="st-form" onSubmit={(e) => { e.preventDefault(); void run("machines.save_host_rules", { host_id: host.id, rules }, "Rules saved."); }}>
        <div class="st-fields">{fields.map(([key, label]) => <label class="dk-field" key={key}><span>{label}</span><input value={rules[key] ?? ""} onInput={(e) => set(key, e.currentTarget.value)} /></label>)}</div>
        <button type="submit" class="dk-btn primary" disabled={busy}>Save rules</button>
      </form>
      <section class="st-section"><h3>Pause alerts</h3>{host.paused_until > 0 && <p class="st-note warn">Paused until {new Date(host.paused_until * 1000).toLocaleString()}{host.pause_reason ? `: ${host.pause_reason}` : ""}</p>}<div class="st-fields"><label class="dk-field"><span>Pause for</span><select value={minutes} onChange={(e) => setMinutes(e.currentTarget.value)}><option value="60">1 hour</option><option value="240">4 hours</option><option value="1440">1 day</option><option value="10080">1 week</option></select></label><label class="dk-field"><span>Reason (optional)</span><input value={reason} onInput={(e) => setReason(e.currentTarget.value)} /></label></div><div class="st-actions"><button type="button" class="dk-btn" disabled={busy} onClick={() => void pause()}>Pause</button>{host.paused_until > 0 && <button type="button" class="dk-btn" disabled={busy} onClick={() => void run("machines.snooze", { host_id: host.id, clear: true }, "Alerts resumed.")}>Resume now</button>}</div></section>
      {error ? <p class="dk-err" role="alert">{error}</p> : note ? <p class="st-note" role="status">{note}</p> : null}
    </div>
  );
}
