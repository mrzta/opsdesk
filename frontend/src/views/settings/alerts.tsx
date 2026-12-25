// Settings → Alerts: where alerts go (one row each, its fields only while you edit it), what you hear
// about (switches that save at once), and the limits servers are held to. From the "alerts" record.
import { Fragment } from "preact";
import { PickButton } from "../vault/pick-button";
import type { ComponentChildren } from "preact";
import { useState } from "preact/hooks";
import { ago } from "../../format";
import { PushRow } from "../../push";
import { loadAlerts, useAlerts } from "../../store";
import type { AlertsRecord, RulesForm } from "../../types";
import { OpenAlerts } from "../alert/alert";
import { Status, op } from "../network/common";
import { Crumbs, usePartAction } from "./common";
import { RulesFields } from "./rules-form";

type Dest = "smtp" | "ntfy" | "webhook";
type Values = Record<string, string>;
type FieldDef = { k: string; label: string; hint?: string; secret?: boolean; wide?: boolean; options?: [string, string][] };

const DESTS: { key: Dest; title: string; secret?: string; fields: FieldDef[]; line: (d: AlertsRecord["destinations"]) => string }[] = [
  {
    key: "smtp",
    title: "Email",
    secret: "has_password",
    line: ({ smtp: s }) => (s.host && s.to ? `To ${s.to}` : "Not set up"),
    fields: [
      { k: "to", label: "Send to" },
      { k: "from_addr", label: "From address" },
      { k: "from_name", label: "Sender name", hint: "Optional. Shown in your inbox, for example OpsDesk." },
      { k: "host", label: "Mail server" },
      { k: "port", label: "Port" },
      { k: "security", label: "Encryption", options: [["starttls", "STARTTLS (usually port 587)"], ["tls", "TLS (usually port 465)"], ["none", "None"]] },
      { k: "user", label: "Sign-in name", hint: "Usually the full email address." },
      { k: "password", label: "Password", secret: true },
    ],
  },
  {
    key: "ntfy",
    title: "ntfy",
    secret: "has_token",
    line: ({ ntfy: n }) => (n.server && n.topic ? `${n.topic} on ${n.server.replace(/^https?:\/\//, "")}` : "Messages through an ntfy server. Not set up"),
    fields: [
      { k: "server", label: "Server", hint: "For example https://ntfy.sh" },
      { k: "topic", label: "Topic" },
      { k: "token", label: "Access token", hint: "Only if the topic needs one.", secret: true },
    ],
  },
  {
    key: "webhook",
    title: "Webhook",
    secret: "has_url",
    line: ({ webhook: w }) => (w.has_url ? `Sends to ${w.url_host}` : "Slack, Discord or your own. Not set up"),
    fields: [{ k: "url", label: "Address", wide: true, secret: true }],
  },
];

function Switch({ id, label, sub, checked, disabled, onChange }: { id: string; label: ComponentChildren; sub?: string; checked: boolean; disabled?: boolean; onChange: (v: boolean) => void }) {
  return (
    <label class="switch-row" for={id}>
      <span class="who"><span>{label}</span>{sub && <span class="sub">{sub}</span>}</span>
      <input id={id} class="switch" type="checkbox" role="switch" checked={checked} disabled={disabled} onChange={(e) => onChange(e.currentTarget.checked)} />
    </label>
  );
}

function DestEditor({ a, dest, close, act }: { a: AlertsRecord; dest: (typeof DESTS)[number]; close: () => void; act: ReturnType<typeof usePartAction> }) {
  const saved = a.destinations[dest.key] as unknown as Record<string, unknown>;
  const [v, setV] = useState<Values>(() => Object.fromEntries(dest.fields.map((f) => [f.k, f.secret ? "" : String(saved[f.k] ?? "")])));
  const hasSecret = !!(dest.secret && saved[dest.secret]);
  const [clear, setClear] = useState(false);
  async function save(e: Event) {
    e.preventDefault();
    // Only this destination is sent; a blank secret keeps the saved one.
    const values = Object.fromEntries(dest.fields.map((f) => [f.k, f.secret && clear ? "__clear__" : v[f.k].trim()]));
    if (await act.run(() => op("alerts.save", { submitted: { [dest.key]: { ...values, enabled: true } } }), () => `${dest.title} saved and turned on.`)) close();
  }
  return (
    <form class="dest-form" onSubmit={save} aria-label={`${dest.title} settings`}>
      <div class="form-grid">
        {dest.fields.map((f) => {
          const id = `al-${dest.key}-${f.k}`;
          return (
            <Fragment key={f.k}>
              <label class={f.wide ? "field wide" : "field"} for={id}>
                <span>{f.label}</span>
                {f.options ? (
                  <select id={id} value={v[f.k]} onChange={(e) => setV({ ...v, [f.k]: e.currentTarget.value })}>
                    {f.options.map(([o, label]) => <option value={o}>{label}</option>)}
                  </select>
                ) : (
                  <input id={id} {...(f.secret ? { type: "password" as const, autoComplete: "new-password", disabled: clear } : { type: "text" as const, autoComplete: "off" })}
                    placeholder={f.secret && hasSecret ? "Saved. Type to replace it" : ""} value={v[f.k]} onInput={(e) => setV({ ...v, [f.k]: e.currentTarget.value })} />
                )}
                {f.hint && <span class="sub">{f.hint}</span>}
              </label>
              {f.secret && !clear && <PickButton set={(x) => setV((old) => ({ ...old, [f.k]: x }))} />}
            </Fragment>
          );
        })}
      </div>
      {hasSecret && <label class="check"><input id={`al-${dest.key}-clear`} type="checkbox" checked={clear} onChange={(e) => setClear(e.currentTarget.checked)} /> Forget the saved {dest.key === "ntfy" ? "token" : dest.key === "webhook" ? "address" : "password"}</label>}
      <div class="btn-row">
        <button class="btn" type="submit" disabled={act.busy}>{act.busy ? "Saving…" : "Save"}</button>
        <button class="btn secondary" type="button" disabled={act.busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

function Destinations({ a }: { a: AlertsRecord }) {
  const act = usePartAction(loadAlerts);
  const [open, setOpen] = useState<Dest | "">("");
  const last = a.last_delivery;
  return (
    <section class="card flow" aria-labelledby="al-where">
      <h2 id="al-where">Where alerts go</h2>
      <ul class="list">
        <PushRow a={a} />
        {DESTS.map((dest) => {
          const saved = a.destinations[dest.key];
          const result = last?.results.find((r) => r.destination === dest.key);
          const failing = saved.enabled && result && !result.ok;
          const setUp = !dest.line(a.destinations).endsWith("Not set up");
          return (
            <li key={dest.key}>
              <div class="dest">
                <span class="who">
                  <strong>{dest.title}</strong>
                  <span class="sub">{dest.line(a.destinations)}</span>
                  {failing && <span class="sub error" role="status">Last one failed {ago(last!.ts)}: {result!.detail}</span>}
                  {saved.enabled && result?.ok && <span class="sub">Last one sent {ago(last!.ts)}</span>}
                </span>
                <span class="btn-row">
                  {saved.enabled && (
                    <button type="button" class="btn secondary" disabled={act.busy} onClick={() => void act.run(async () => {
                      const r = await op<{ ok: boolean; message: string }>("alerts.test", { destination: dest.key });
                      await loadAlerts(); // the row shows why, next to what to change
                      if (!r.ok) throw new Error(`The ${dest.title.toLowerCase()} test failed.`);
                    }, () => `Test sent by ${dest.title.toLowerCase()}.`)}>Send test</button>
                  )}
                  <button type="button" class="btn secondary" aria-expanded={open === dest.key} onClick={() => setOpen(open === dest.key ? "" : dest.key)}>{setUp ? "Edit" : "Set up"}</button>
                  {setUp && <input class="switch" type="checkbox" role="switch" id={`al-on-${dest.key}`} aria-label={`Send alerts by ${dest.title.toLowerCase()}`} checked={saved.enabled} disabled={act.busy}
                    onChange={(e) => { const on = e.currentTarget.checked; void act.run(() => op("alerts.save", { submitted: { [dest.key]: { enabled: on } } }), () => `${dest.title} turned ${on ? "on" : "off"}.`); }} />}
                </span>
              </div>
              {open === dest.key && <DestEditor a={a} dest={dest} close={() => setOpen("")} act={act} />}
            </li>
          );
        })}
      </ul>
      <Status error={act.error} note={act.note} />
    </section>
  );
}

const REPEAT: [number, string][] = [[900, "15 minutes"], [3600, "1 hour"], [14400, "4 hours"], [43200, "12 hours"], [86400, "1 day"]];

function Events({ a }: { a: AlertsRecord }) {
  const act = usePartAction(loadAlerts);
  const save = (submitted: Record<string, unknown>) => act.run(() => op("alerts.save", { submitted }), () => "Saved.");
  const set = (key: string, value: unknown) => save({ events: { [key]: value } });
  const obj = (k: string) => (typeof a.events[k] === "object" ? a.events[k] : { enabled: false }) as { enabled: boolean; client?: string; minutes?: number | string; threshold_mb?: number | string };
  const off = obj("client_offline_long");
  const back = obj("client_online_back");
  const disk = obj("disk_low");
  const groups = [...new Set(a.event_catalog.map((e) => e.group))];
  const device = (key: string, cur: typeof off, label: string) => (
    <select id={`al-${key}-dev`} aria-label={label} value={cur.client ?? ""} disabled={act.busy} onChange={(e) => void set(key, { client: e.currentTarget.value, enabled: !!e.currentTarget.value })}>
      <option value="">Choose a device</option>
      {[...new Set([...(cur.client ? [cur.client] : []), ...a.clients])].map((c) => <option value={c}>{c}</option>)}
    </select>
  );
  const repeats = REPEAT.some(([s]) => s === a.cooldown_secs) ? REPEAT : ([[a.cooldown_secs, `${Math.round(a.cooldown_secs / 60)} minutes`], ...REPEAT] as [number, string][]);
  return (
    <section class="card flow" aria-labelledby="al-what">
      <div class="section-head">
        <h2 id="al-what">What you hear about</h2>
        <span class="save-state" role="status">{act.busy ? "Saving…" : act.error ? "" : act.note}</span>
      </div>
      {act.error && <p class="error" role="alert">{act.error}</p>}
      <div class="event-groups">
        {groups.map((g) => (
          <fieldset class="event-group" key={g}>
            <legend>{g}</legend>
            {a.event_catalog.filter((e) => e.group === g).map((e) => (
              <Switch key={e.key} id={`al-ev-${e.key}`} label={e.label} checked={a.events[e.key] === true} disabled={act.busy} onChange={(v) => void set(e.key, v)} />
            ))}
            {g === "Devices" && (
              <>
                <Switch id="al-off-on" label="One device is offline too long" checked={off.enabled} disabled={act.busy || !off.client} onChange={(v) => void set("client_offline_long", { enabled: v })} />
                <div class="sub-fields">
                  {device("client_offline_long", off, "Device to watch for being offline")}
                  <select id="al-off-min" aria-label="Offline for" value={String(off.minutes ?? 60)} disabled={act.busy} onChange={(e) => void set("client_offline_long", { minutes: e.currentTarget.value })}>
                    {[...new Set(["15", "60", "240", "1440", String(off.minutes ?? 60)])].map((m) => <option value={m}>{Number(m) % 60 ? `${m} minutes` : Number(m) >= 1440 ? `${Number(m) / 1440} day${m === "1440" ? "" : "s"}` : `${Number(m) / 60} hour${m === "60" ? "" : "s"}`}</option>)}
                  </select>
                </div>
                <Switch id="al-back-on" label="One device comes back online" checked={back.enabled} disabled={act.busy || !back.client} onChange={(v) => void set("client_online_back", { enabled: v })} />
                <div class="sub-fields">{device("client_online_back", back, "Device to watch for coming back")}</div>
              </>
            )}
            {g === "OpsDesk" && (
              <Switch id="al-disk-on" label={`This server has under ${disk.threshold_mb ?? 512} MB of disk left`} checked={disk.enabled} disabled={act.busy} onChange={(v) => void set("disk_low", { enabled: v })} />
            )}
          </fieldset>
        ))}
      </div>
      <label class="switch-row" for="al-cool">
        <span class="who"><span>Repeat an alert while the problem lasts</span></span>
        <select id="al-cool" value={String(a.cooldown_secs)} disabled={act.busy} onChange={(e) => void save({ cooldown_secs: Number(e.currentTarget.value) })}>
          {repeats.map(([s, label]) => <option value={String(s)}>every {label}</option>)}
        </select>
      </label>
    </section>
  );
}

function Limits({ a }: { a: AlertsRecord }) {
  const act = usePartAction(loadAlerts);
  const [edit, setEdit] = useState(false);
  const [rules, setRules] = useState<RulesForm>(a.fleet_rules);
  const r = a.fleet_rules;
  return (
    <section class="card flow" aria-labelledby="al-limits">
      <div class="section-head">
        <h2 id="al-limits">Limits for servers</h2>
        {!edit && <button type="button" class="btn secondary" onClick={() => (setRules(a.fleet_rules), setEdit(true))}>Edit</button>}
      </div>
      {!edit ? (
        <p class="muted">
          Alert when CPU is over {r.cpu}% for {r.cpu_for} min, memory over {r.mem}% for {r.mem_for} min, a disk over {r.disk_warn}% (critical {r.disk_critical}%), or a server can't be reached for {r.unreachable_for} min.
        </p>
      ) : (
        <form class="flow" onSubmit={async (e) => {
          e.preventDefault();
          if (await act.run(() => op("machines.save_fleet_rules", { rules }), () => "Saved.")) setEdit(false);
        }}>
          <RulesFields id="fl" value={rules} onChange={setRules} />
          <div class="btn-row">
            <button class="btn" type="submit" disabled={act.busy}>{act.busy ? "Saving…" : "Save"}</button>
            <button class="btn secondary" type="button" onClick={() => setEdit(false)}>Cancel</button>
          </div>
        </form>
      )}
      <Status error={act.error} note={act.note} />
      {a.overrides.length > 0 && (
        <>
          <h3>Servers with their own limits</h3>
          <ul class="list">
            {a.overrides.map((h) => (
              <li key={h.id}>
                <a class="row" href={`/app/devices/${encodeURIComponent(h.device)}/health`}>
                  <span class="who"><strong>{h.name}</strong><span class="sub">{h.overrides.length ? h.overrides.join(", ") : "Same limits"}</span></span>
                  {h.paused_until > 0 && <span class="pill tone-warn">Paused{h.pause_reason ? `: ${h.pause_reason}` : ""}</span>}
                </a>
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}

function History({ a }: { a: AlertsRecord }) {
  const act = usePartAction(loadAlerts);
  const [raw, setRaw] = useState(String(a.retention.raw_hours));
  const [days, setDays] = useState(String(a.retention.hourly_days));
  const save = (prune: boolean) => act.run(() => op("machines.save_retention", { raw_hours: raw, hourly_days: days, prune }), () => (prune ? "Saved, and older samples removed." : "Saved."));
  return (
    <details class="card">
      <summary><strong>Server history</strong> <span class="sub">{(a.storage.db_bytes / 1048576).toFixed(1)} MB for {a.storage.hosts} servers</span></summary>
      <form class="flow" onSubmit={(e) => (e.preventDefault(), void save(false))}>
        <div class="form-grid">
          <label class="field" for="rt-raw"><span>Keep every sample for (hours)</span><input id="rt-raw" inputMode="numeric" value={raw} onInput={(e) => setRaw(e.currentTarget.value)} /></label>
          <label class="field" for="rt-days"><span>Keep hourly averages for (days)</span><input id="rt-days" inputMode="numeric" value={days} onInput={(e) => setDays(e.currentTarget.value)} /></label>
        </div>
        <div class="btn-row">
          <button class="btn" type="submit" disabled={act.busy}>Save</button>
          <button class="btn secondary" type="button" disabled={act.busy} onClick={() => void save(true)}>Save and remove older samples now</button>
        </div>
        <Status error={act.error} note={act.note} />
      </form>
    </details>
  );
}

export function AlertsView() {
  const { alerts: a, error } = useAlerts();
  const none = a && !Object.values(a.destinations).some((d) => d.enabled);
  return (
    <>
      <Crumbs here="Alerts" />
      <h2 class="ph-section">Alerts</h2>
      {error && <p class="error" role="alert">{error}</p>}
      {!a && !error && <span class="skeleton" role="status" aria-label="Loading" />}
      {none && <p class="notice tone-warn" role="status">Nothing is set up to receive alerts, so you only see problems here in OpsDesk.</p>}
      {!!a?.open.length && <OpenAlerts rows={a.open} />}
      {a && (
        <div class="grid12">
          <div class="w4 col">
            <Destinations a={a} />
            <Limits a={a} />
            <History a={a} />
          </div>
          <div class="w8 col">
            <Events a={a} />
          </div>
        </div>
      )}
    </>
  );
}
