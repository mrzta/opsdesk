import { Fragment } from "preact";
import { PickButton } from "../../../src/views/vault/pick-button";
import { useState } from "preact/hooks";
import { call } from "../../../src/api";
import { errText } from "../../pieces";
import { ask } from "../../../src/modal";
import { loadAlerts, useAlerts, useTick } from "../../../src/store";
import { loadSettings } from "../../../src/settings-store";
import type { AlertsRecord, RulesForm } from "../../../src/types";
import { openPage } from "../../nav";
import { openPcSection, useHost } from "../../bridge";
import "./phone-settings.css";

function runAction(setBusy: (v: boolean) => void, setError: (v: string) => void, setNote: (v: string) => void, fn: () => Promise<unknown>, note = "Saved.", done?: () => void) {
  setBusy(true); setError(""); setNote("");
  void fn().then(async () => {
    await Promise.all([loadAlerts(), loadSettings()]);
    setNote(note);
    done?.();
  }).catch((e) => setError(errText(e))).finally(() => setBusy(false));
}

function Status({ error, note }: { error: string; note: string }) {
  return <>{error ? <p class="dk-err" role="alert">{error}</p> : note ? <p class="st-note" role="status">{note}</p> : null}</>;
}

export function AlertsPart() {
  const { alerts, error } = useAlerts();
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState("");
  const [note, setNote] = useState("");
  useTick(30);
  if (!alerts) {
    return (
      <>
        <h2 class="ph-section">Alerts</h2>
        {error ? <p class="dk-err" role="alert">{error}{" "}<button type="button" class="dk-link" onClick={() => void loadAlerts()}>Try again</button></p> : <p class="dk-muted" role="status">Loading…</p>}
      </>
    );
  }
  const set = (submitted: Record<string, unknown>, done = "Saved.") =>
    runAction(setBusy, setActionError, setNote, () => call("alerts.save", { submitted }), done);
  const enabled = Object.values(alerts.destinations).filter((d) => d.enabled).length;
  return (
    <div class="st-detail-inner">
      <div class="st-head"><h2 class="ph-section">Alerts</h2><span class={`st-pill ${alerts.state.tone}`}>{enabled ? `${enabled} destination${enabled === 1 ? "" : "s"} on` : "Nothing receiving alerts"}</span></div>
      <Status error={actionError} note={note} />
      {error && <p class="dk-err" role="alert">{error}{" "}<button type="button" class="dk-link" onClick={() => void loadAlerts()}>Try again</button></p>}
      {enabled === 0 && <p class="st-note warn">OpsDesk will only show problems here until a destination is set.</p>}
      {alerts.open.length > 0 && (
        <section class="st-section" aria-labelledby="st-alert-open">
          <h3 id="st-alert-open">Wrong now</h3>
          <div class="st-table">
            {alerts.open.map((a) => (
              <button type="button" class="st-rowline" key={a.id} onClick={() => openPage(`/alerts/${encodeURIComponent(a.id)}`)}>
                <div><strong>{a.title}</strong><small>{a.acked ? "Acknowledged" : a.snoozed > Date.now() / 1000 ? "Snoozed" : "Open now"}</small></div>
                <span class="dk-link">Open</span>
              </button>
            ))}
          </div>
        </section>
      )}
      <section class="st-section" aria-labelledby="st-alert-dest">
        <h3 id="st-alert-dest">Where alerts go</h3>
        <div class="st-table">
          <PushDestination alert={alerts} busy={busy} setBusy={setBusy} setError={setActionError} setNote={setNote} />
          {(["smtp", "ntfy", "webhook"] as const).map((key) => {
            const d = alerts.destinations[key];
            const title = key === "smtp" ? "Email" : key === "ntfy" ? "ntfy" : "Webhook";
            const line = key === "smtp" ? (d as AlertsRecord["destinations"]["smtp"]).to || "Not set up" : key === "ntfy" ? (d as AlertsRecord["destinations"]["ntfy"]).topic || "Not set up" : ((d as AlertsRecord["destinations"]["webhook"]).has_url ? (d as AlertsRecord["destinations"]["webhook"]).url_host : "Not set up");
            return (
              <div class="st-rowline" key={key}>
                <div><strong>{title}</strong><small>{line}</small></div>
                {d.enabled && <button type="button" class="dk-btn" disabled={busy} onClick={() => runAction(setBusy, setActionError, setNote, () => sendTest(key), `Test sent by ${title}.`)}>Send test</button>}
                <button type="button" class="dk-btn" disabled={busy} onClick={() => void editDestination(key, title, d, setBusy, setActionError, setNote)}>Edit</button>
                <label class="st-switch"><span class="sr-only">Send alerts by {title}</span><input type="checkbox" role="switch" checked={d.enabled} disabled={busy} onChange={(e) => set({ [key]: { enabled: e.currentTarget.checked } }, `${title} turned ${e.currentTarget.checked ? "on" : "off"}.`)} /></label>
              </div>
            );
          })}
        </div>
      </section>
      <section class="st-section" aria-labelledby="st-alert-events">
        <h3 id="st-alert-events">What you hear about</h3>
        {alerts.event_catalog.map((e) => (
          <label class="st-checkrow" key={e.key}>
            <span>{e.label}</span>
            <input type="checkbox" role="switch" checked={alerts.events[e.key] === true} disabled={busy} onChange={(ev) => set({ events: { [e.key]: ev.currentTarget.checked } })} />
          </label>
        ))}
        <DeviceEvents alert={alerts} set={set} busy={busy} />
        <DiskEvent alert={alerts} set={set} busy={busy} />
        <Cooldown alert={alerts} set={set} busy={busy} />
      </section>
      <FleetRules alert={alerts} busy={busy} setBusy={setBusy} setError={setActionError} setNote={setNote} />
      <KeepHistory alert={alerts} busy={busy} setBusy={setBusy} setError={setActionError} setNote={setNote} />
    </div>
  );
}

async function sendTest(destination: string) {
  const r = await call<{ ok: boolean; message: string }>("alerts.test", { destination });
  if (!r.ok) throw new Error(r.message || "The test was not sent.");
}

function PushDestination({ alert, busy, setBusy, setError, setNote }: PartProps) {
  const devices = alert.destinations.push.devices;
  const host = useHost();
  async function remove(id: string, name: string) {
    runAction(setBusy, setError, setNote, () => call("alerts.push_remove", { id }), `${name} gets no more notifications.`);
  }
  return (
    <div class="st-push">
      <div class="st-rowline">
        <div><strong>Notifications</strong><small>{devices.length ? `${devices.length} phone or browser subscription${devices.length === 1 ? "" : "s"}` : "On this phone or browser"}</small></div>
        {devices.length > 0 && <button type="button" class="dk-btn" disabled={busy} onClick={() => runAction(setBusy, setError, setNote, () => sendTest("push"), "Test sent. It should arrive in a few seconds.")}>Send test</button>}
        {host.vpn && <button type="button" class="dk-btn" disabled={busy} onClick={() => openPcSection()}>Manage</button>}
      </div>
      {devices.map((d) => (
        <div class="st-rowline st-push-device" key={d.id}>
          <div><strong>{d.name}</strong><small>Notification subscription</small></div>
          <button type="button" class="dk-btn" disabled={busy} onClick={() => void remove(d.id, d.name)}>Turn off</button>
        </div>
      ))}
    </div>
  );
}

type PartProps = { alert: AlertsRecord; busy: boolean; setBusy: (v: boolean) => void; setError: (v: string) => void; setNote: (v: string) => void };

function KeepHistory({ alert, busy, setBusy, setError, setNote }: PartProps) {
  const [raw, setRaw] = useState(String(alert.retention.raw_hours));
  const [days, setDays] = useState(String(alert.retention.hourly_days));
  const save = (prune: boolean) => runAction(setBusy, setError, setNote, () => call("machines.save_retention", { raw_hours: raw, hourly_days: days, prune }), prune ? "Saved, and older history removed." : "Saved.");
  async function removeOld() {
    const yes = await ask<boolean>("Remove older history now?", (close) => (
      <div class="dk-form"><p>Samples and averages older than these limits are deleted for good.</p><div class="dk-actions"><button type="button" class="dk-btn danger" onClick={() => close(true)}>Remove</button><button type="button" class="dk-btn" onClick={() => close()}>Cancel</button></div></div>
    ));
    if (yes) save(true);
  }
  return (
    <form class="st-section st-form" onSubmit={(e) => (e.preventDefault(), save(false))}>
      <h3>Server history, {(alert.storage.db_bytes / 1048576).toFixed(1)} MB</h3>
      <div class="st-fields">
        <label class="dk-field"><span>Keep every sample for (hours)</span><input inputMode="numeric" value={raw} onInput={(e) => setRaw(e.currentTarget.value)} /></label>
        <label class="dk-field"><span>Keep hourly averages for (days)</span><input inputMode="numeric" value={days} onInput={(e) => setDays(e.currentTarget.value)} /></label>
      </div>
      <div class="st-actions"><button type="submit" class="dk-btn" disabled={busy}>Save</button><button type="button" class="dk-btn" disabled={busy} onClick={() => void removeOld()}>Save and remove older history</button></div>
    </form>
  );
}

async function editDestination(key: "smtp" | "ntfy" | "webhook", title: string, saved: unknown, setBusy: (v: boolean) => void, setError: (v: string) => void, setNote: (v: string) => void) {
  const s = saved as Record<string, unknown>;
  const fields = key === "smtp"
    ? [["to", "Send to"], ["from_addr", "From address"], ["from_name", "Sender name"], ["host", "Mail server"], ["port", "Port"], ["security", "Encryption"], ["user", "Sign-in name"], ["password", "Password"]]
    : key === "ntfy" ? [["server", "Server"], ["topic", "Topic"], ["token", "Access token"]] : [["url", "Address"]];
  const values = Object.fromEntries(fields.map(([k]) => [k, String(s[k] ?? "")]));
  const valuesOk = await ask<Record<string, string>>(`${title} settings`, (close) => (
    <DestinationForm fields={fields as [string, string][]} values={values} close={close} />
  ), true);
  if (!valuesOk) return;
  runAction(setBusy, setError, setNote, () => call("alerts.save", { submitted: { [key]: { ...valuesOk, enabled: true } } }), `${title} saved.`);
}

function DestinationForm({ fields, values, close }: { fields: [string, string][]; values: Record<string, string>; close: (v?: Record<string, string>) => void }) {
  const [v, setV] = useState(values);
  const [clear, setClear] = useState(false);
  return (
    <form class="dk-form" onSubmit={(e) => {
      e.preventDefault();
      close(Object.fromEntries(Object.entries(v).map(([key, value]) => [key, clear && (key === "password" || key === "token" || key === "url") ? "__clear__" : value])));
    }}>
      {fields.map(([key, label]) => (
        <Fragment key={key}>
          <label class="dk-field">
            <span>{label}</span>
            {key === "security" ? (
              <select value={v[key]} onChange={(e) => setV({ ...v, [key]: e.currentTarget.value })}>
                <option value="starttls">STARTTLS (usually port 587)</option>
                <option value="tls">TLS (usually port 465)</option>
                <option value="none">None</option>
              </select>
            ) : key === "password" || key === "token" || key === "url" ? (
              <input type="password" value={v[key]} disabled={clear} placeholder="Leave empty to keep the saved secret" onInput={(e) => setV({ ...v, [key]: e.currentTarget.value })} />
            ) : (
              <input type="text" value={v[key]} onInput={(e) => setV({ ...v, [key]: e.currentTarget.value })} />
            )}
          </label>
          {(key === "password" || key === "token" || key === "url") && !clear && <PickButton set={(x) => setV((old) => ({ ...old, [key]: x }))} />}
        </Fragment>
      ))}
      {fields.some(([key]) => key === "password" || key === "token" || key === "url") && (
        <label class="st-checkrow"><span>Forget the saved secret</span><input type="checkbox" role="switch" checked={clear} onChange={(e) => setClear(e.currentTarget.checked)} /></label>
      )}
      <div class="dk-actions"><button type="submit" class="dk-btn primary">Save</button><button type="button" class="dk-btn" onClick={() => close()}>Cancel</button></div>
    </form>
  );
}

function DeviceEvents({ alert, set, busy }: { alert: AlertsRecord; set: (submitted: Record<string, unknown>, done?: string) => void; busy: boolean }) {
  const off = typeof alert.events.client_offline_long === "object" ? alert.events.client_offline_long as { enabled: boolean; client?: string; minutes?: number | string } : { enabled: false };
  const back = typeof alert.events.client_online_back === "object" ? alert.events.client_online_back as { enabled: boolean; client?: string } : { enabled: false };
  const clients = [...new Set([...(off.client ? [off.client] : []), ...(back.client ? [back.client] : []), ...alert.clients])];
  return (
    <>
      <label class="st-checkrow"><span>One device is offline too long</span><input type="checkbox" role="switch" checked={off.enabled} disabled={busy || !off.client} onChange={(e) => set({ events: { client_offline_long: { ...off, enabled: e.currentTarget.checked } } })} /></label>
      <div class="st-fields">
        <label class="dk-field"><span>Device for offline alerts</span><select value={off.client ?? ""} disabled={busy} onChange={(e) => set({ events: { client_offline_long: { ...off, client: e.currentTarget.value, enabled: !!e.currentTarget.value } } })}><option value="">Choose a device</option>{clients.map((c) => <option value={c} key={c}>{c}</option>)}</select></label>
        <label class="dk-field"><span>Offline for</span><select value={String(off.minutes ?? 60)} disabled={busy} onChange={(e) => set({ events: { client_offline_long: { ...off, minutes: e.currentTarget.value } } })}><option value="15">15 minutes</option><option value="60">1 hour</option><option value="240">4 hours</option><option value="1440">1 day</option></select></label>
      </div>
      <label class="st-checkrow"><span>One device comes back online</span><input type="checkbox" role="switch" checked={back.enabled} disabled={busy || !back.client} onChange={(e) => set({ events: { client_online_back: { ...back, enabled: e.currentTarget.checked } } })} /></label>
      <label class="dk-field"><span>Device for online alerts</span><select value={back.client ?? ""} disabled={busy} onChange={(e) => set({ events: { client_online_back: { ...back, client: e.currentTarget.value, enabled: !!e.currentTarget.value } } })}><option value="">Choose a device</option>{clients.map((c) => <option value={c} key={c}>{c}</option>)}</select></label>
    </>
  );
}

function DiskEvent({ alert, set, busy }: { alert: AlertsRecord; set: (submitted: Record<string, unknown>, done?: string) => void; busy: boolean }) {
  const disk = typeof alert.events.disk_low === "object" ? alert.events.disk_low as { enabled: boolean; threshold_mb?: number | string } : { enabled: false };
  return (
    <label class="st-checkrow">
      <span>This server has under {disk.threshold_mb ?? 512} MB of disk left</span>
      <input type="checkbox" role="switch" checked={disk.enabled} disabled={busy} onChange={(e) => set({ events: { disk_low: { ...disk, enabled: e.currentTarget.checked } } })} />
    </label>
  );
}

function Cooldown({ alert, set, busy }: { alert: AlertsRecord; set: (submitted: Record<string, unknown>, done?: string) => void; busy: boolean }) {
  const choices: [number, string][] = [[900, "15 minutes"], [3600, "1 hour"], [14400, "4 hours"], [43200, "12 hours"], [86400, "1 day"]];
  const repeat = choices.some(([seconds]) => seconds === alert.cooldown_secs) ? choices : [[alert.cooldown_secs, `${Math.round(alert.cooldown_secs / 60)} minutes`], ...choices] as [number, string][];
  return (
    <label class="st-checkrow">
      <span>Repeat an alert while the problem lasts</span>
      <select value={String(alert.cooldown_secs)} disabled={busy} onChange={(e) => set({ cooldown_secs: Number(e.currentTarget.value) })}>
        {repeat.map(([seconds, label]) => <option value={String(seconds)} key={seconds}>every {label}</option>)}
      </select>
    </label>
  );
}

function FleetRules({ alert, busy, setBusy, setError, setNote }: { alert: AlertsRecord; busy: boolean; setBusy: (v: boolean) => void; setError: (v: string) => void; setNote: (v: string) => void }) {
  const [rules, setRules] = useState<RulesForm>({ ...alert.fleet_rules });
  const [edit, setEdit] = useState(false);
  const set = (key: string, value: string) => setRules((now) => ({ ...now, [key]: value }));
  const fields: [string, string][] = [
    ["cpu", "CPU above (%)"], ["cpu_for", "CPU for (minutes)"], ["mem", "Memory above (%)"], ["mem_for", "Memory for (minutes)"],
    ["disk_warn", "Disk warning (%)"], ["disk_critical", "Disk critical (%)"], ["unreachable_for", "Unreachable (minutes)"],
  ];
  return (
    <section class="st-section" aria-labelledby="st-alert-limits">
      <div class="st-section-head"><h3 id="st-alert-limits">Limits for servers</h3><button type="button" class="dk-btn" disabled={busy} onClick={() => { setRules({ ...alert.fleet_rules }); setEdit(!edit); }}>{edit ? "Cancel" : "Edit"}</button></div>
      {edit ? (
        <form class="st-form" onSubmit={(e) => {
          e.preventDefault();
          runAction(setBusy, setError, setNote, () => call("machines.save_fleet_rules", { rules }), "Server limits saved.", () => setEdit(false));
        }}>
          <div class="st-fields">{fields.map(([key, label]) => <label class="dk-field" key={key}><span>{label}</span><input value={rules[key] ?? ""} onInput={(e) => set(key, e.currentTarget.value)} /></label>)}</div>
          <button type="submit" class="dk-btn primary" disabled={busy}>Save</button>
        </form>
      ) : (
        <p class="dk-muted">CPU {alert.fleet_rules.cpu}% for {alert.fleet_rules.cpu_for} min · Memory {alert.fleet_rules.mem}% · Disk {alert.fleet_rules.disk_warn}% / {alert.fleet_rules.disk_critical}%</p>
      )}
    </section>
  );
}
