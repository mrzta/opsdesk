// Home: the board. One strip of vitals, what needs you, the service tiles, servers and devices as
// tables. What happened is on the Activity page only. Everything renders from the stores; each panel fails on its own.
import { Fragment } from "preact";
import { Explain } from "./ask/explain";
import { Info, Search } from "lucide-preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { call } from "../api";
import { ago } from "../format";
import { useDeviceDetail } from "../device-store";
import { useMode } from "../mode";
import { useSettings } from "../settings-store";
import { vpnAnswer } from "../vpn-state";
import { load, loadAttention, loadNetwork, loadServices, useAttention, useDevices, useNetwork, useRates, useTick } from "../store";
import type { AttentionItem, Severity, Tone } from "../types";
import { Drawer } from "./dash/drawer";
import { MeterCell, PanelError, St } from "./dash/bits";
import { CHECKS, GROUPS, networkTiles, stackTiles, storageTiles, vitals } from "./dash/model";
import { useDocker } from "../docker-data";
import type { Group, Tile, Vital } from "./dash/model";
import { askNow, countWords, useAsk } from "./ask/bits";
import { Meter } from "./state";
import { Carousel } from "./dash/carousel";
import { ServerSheet, Tanks } from "./dash/servers";
import { StreamHero } from "./stream";
import { failText, copyText } from "../crash";
import { FixButton } from "../remove-machine";

const SEV_ORDER: Record<Severity, number> = { critical: 0, warning: 1, info: 2 };
const SEV_LABEL: Record<Severity, string> = { critical: "Critical", warning: "Warning", info: "Info" };

const MAINTENANCE: { label: string; href: string; note: string }[] = [
  { label: "Updates", href: "/app/updates", note: "Update every server" },
  { label: "Certificate", href: "/app/settings/certificate", note: "HTTPS for this interface" },
  { label: "Alerts", href: "/app/settings/alerts", note: "What gets reported, and where" },
  { label: "Security", href: "/app/settings/security", note: "Password, two-factor, sessions" },
  { label: "Version", href: "/app/settings/version", note: "Releases and what changed" },
  { label: "All settings", href: "/app/settings", note: "Every part, in one list" },
  { label: "Activity log", href: "/app/activity", note: "Everything that happened" },
];

const TONE_WORD: Partial<Record<Tone, string>> = { ok: "Healthy", warn: "Degraded", bad: "Down" };

const errMessage = failText;

const sevTone = (s: Severity): Tone => (s === "critical" ? "bad" : s === "warning" ? "warn" : "idle");

/** What is waiting on the server that comes first, so the fix is judged without opening it. */
function WaitingPackages({ id }: { id: string }) {
  const { detail } = useDeviceDetail(id);
  const all = detail?.updates?.pending.packages ?? [];
  if (!all.length) return null;
  const rows = [...all].sort((a, b) => Number(!!b.security) - Number(!!a.security));
  return (
    <ul class="pkgs" aria-label="Waiting updates">
      {rows.slice(0, 5).map((p) => (
        <li key={p.name}>
          <span>{p.name}</span>
          <span class="num">{p.new || ""}</span>
          <span class="s">{p.security ? "Security" : ""}</span>
        </li>
      ))}
      {rows.length > 5 && <li><span class="s">{rows.length - 5} more</span></li>}
    </ul>
  );
}

function TileCard({ t, onInfo }: { t: Tile; onInfo: (t: Tile) => void }) {
  return (
    <div class="tile">
      <a href={t.href}>
        <t.Icon size={20} strokeWidth={1.75} aria-hidden="true" />
        <span>
          <strong>
            {t.label}
            {t.badge && <span class="tag">{t.badge}</span>}
          </strong>
          {t.status && <small class={/\d/.test(t.status) ? "num" : ""}>{t.status}</small>}
        </span>
        <span class={`d ${t.tone}`} aria-hidden="true" />
        {TONE_WORD[t.tone] && <span class="sr-only">{TONE_WORD[t.tone]}</span>}
      </a>
      <button type="button" aria-label={`Details for ${t.label}`} onClick={() => onInfo(t)}>
        <Info size={17} aria-hidden="true" />
      </button>
    </div>
  );
}

/** Arrow keys move between tiles by position, whatever the column count is. */
function arrowNav(e: KeyboardEvent) {
  const dir = { ArrowRight: [1, 0], ArrowLeft: [-1, 0], ArrowDown: [0, 1], ArrowUp: [0, -1] }[e.key];
  if (!dir || (e.target as HTMLElement).closest("input")) return;
  const cur = (e.target as HTMLElement).closest<HTMLElement>(".tile > a, .tile > button");
  if (!cur) return;
  const here = cur.getBoundingClientRect();
  let best: HTMLElement | null = null;
  let bestScore = Infinity;
  for (const el of (e.currentTarget as HTMLElement).querySelectorAll<HTMLElement>(".tile > a")) {
    if (el === cur || !el.offsetParent) continue;
    const r = el.getBoundingClientRect();
    const along = dir[0] ? (r.left - here.left) * dir[0] : (r.top - here.top) * dir[1];
    if (along <= 4) continue;
    const across = Math.abs(dir[0] ? r.top - here.top : r.left - here.left);
    const score = along + across * 3;
    if (score < bestScore) {
      best = el;
      bestScore = score;
    }
  }
  if (best) {
    e.preventDefault();
    best.focus();
  }
}

/** A question from the first page, and what last night's audit found. Not there until AI is set up. */
function AskPanel() {
  const d = useAsk();
  const [q, setQ] = useState("");
  if (!d?.ready) return null;
  const last = d.audit.last;
  return (
    <section class="pn askp" aria-label="Ask OpsDesk">
      <form
        class="ask-box"
        onSubmit={(e) => {
          e.preventDefault();
          if (q.trim()) askNow(q.trim());
        }}
      >
        <input type="text" enterkeyhint="send" maxLength={1000} aria-label="Ask OpsDesk" placeholder={`Ask: ${d.samples[0]}`} value={q} onInput={(e) => setQ(e.currentTarget.value)} />
        <button type="submit" class="btn">Ask</button>
      </form>
      <p class="s">
        {last ? <a href="/app/ask">Last audit, {ago(last.created)}: {countWords(last.counts)}</a> : <a href="/app/ask">Let it audit every server</a>}
        {d.audit.failed && " (the one after it did not finish)"}
      </p>
    </section>
  );
}

/** `traffic`: the drawing of live traffic, which the phone app leaves out. */
export function OverviewView({ traffic = true }: { traffic?: boolean }) {
  const [mode] = useMode();
  const { items, headline, error: attError } = useAttention();
  const { devices, loaded: devLoaded, error: devError } = useDevices();
  const { network, error: netError, cached: netCached, timedOut: netTimedOut } = useNetwork();
  const rates = useRates();
  const docker = useDocker();
  const { services, servicesLoaded: svcLoaded, servicesError: svcError } = docker;
  const { settings } = useSettings();
  const [q, setQ] = useState("");
  const [tile, setTile] = useState<Tile | null>(null);
  const [vital, setVital] = useState<Vital | null>(null);
  const [server, setServer] = useState("");
  const [busyId, setBusyId] = useState("");
  const [actionErr, setActionErr] = useState("");
  const [copied, setCopied] = useState("");
  const filter = useRef<HTMLInputElement>(null);
  useTick(15);

  // Typing anywhere on the page starts filtering, like a launcher (never hijacking "/" or dialogs).
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      const t = e.target as HTMLElement;
      if (e.ctrlKey || e.metaKey || e.altKey || e.key === "/" || document.querySelector("dialog[open]") || t.closest("input, textarea, select, dialog, [contenteditable]")) return;
      if (e.key.length === 1 && /\S/.test(e.key)) filter.current?.focus();
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const all = useMemo(
    () => [...networkTiles(network), ...stackTiles(docker), ...storageTiles()],
    [network, services, docker.devices, docker.fleet, docker.answers],
  );
  const terms = q.toLowerCase().split(/\s+/).filter(Boolean);
  const shown = terms.length
    ? all.filter((t) => terms.every((w) => `${t.label} ${t.group} ${t.badge ?? ""} ${t.copy ?? ""}`.toLowerCase().includes(w)))
    : all;

  const active = useMemo(
    () => items.filter((i) => !i.dismissed).sort((a: AttentionItem, c: AttentionItem) => SEV_ORDER[a.severity] - SEV_ORDER[c.severity] || a.since - c.since),
    [items],
  );
  const dismissed = items.filter((i) => i.dismissed);
  const servers = devices.filter((d) => d.managed);
  const peers = devices.filter((d) => !d.managed && d.vpn);
  const todo = (settings?.parts ?? []).filter((p) => p.state.tone !== "ok");

  async function toggleDismiss(id: string, dismiss: boolean) {
    setBusyId(id);
    setActionErr("");
    try {
      await call(dismiss ? "insights.dismiss" : "insights.restore", { id });
      await loadAttention();
    } catch (e) {
      setActionErr(errMessage(e));
    } finally {
      setBusyId("");
    }
  }

  async function copy(text: string) {
    if (await copyText(text)) {
      setCopied(text);
      setTimeout(() => setCopied(""), 1500);
    } else setCopied("");
  }

  const zoneErrors: Partial<Record<Group, [string, string, () => Promise<void>]>> = {
    VPN: netError ? ["VPN", netError, loadNetwork] : undefined,
    [CHECKS]: svcError ? ["Service checks", svcError, loadServices] : undefined,
  };


  const nCrit = active.filter((i) => i.severity === "critical").length;
  const nWarn = active.filter((i) => i.severity === "warning").length;
  const nInfo = active.length - nCrit - nWarn;
  const summary = headline
    ? active.length
      ? [nCrit && `${nCrit} critical`, nWarn && `${nWarn} ${nWarn === 1 ? "warning" : "warnings"}`, nInfo && `${nInfo} to know about`].filter(Boolean).join(", ")
      : headline.title
    : "";
  const vit = vitals(devices, docker);
  const liveTile = tile ? all.find((t) => t.id === tile.id) ?? tile : null;
  const liveVital = vital ? vit.find((v) => v.key === vital.key) ?? vital : null;
  const shownNeeds = mode === "admin" ? active : active.slice(0, 5);
  const first = active.find((i) => i.severity !== "info");
  const then = shownNeeds.filter((i) => i !== first);
  const firstUpdates =
    first?.target.url.startsWith("/app/updates?") &&
    first.target.kind === "device" &&
    (first.id.endsWith(":security") || first.id.endsWith(":stacks"))
      ? first.target.id
      : "";

  const answer = vpnAnswer(network, netError, "home", { cached: netCached, timedOut: netTimedOut, devices, rates });

  return (
    <div class="board">
      <div class="vpn-open home-open">
        <a href="/app/network">
          {answer.title && <h1 class={answer.tone}>{answer.title}</h1>}
          {answer.devices && <p>{answer.devices}</p>}
        </a>
        {(answer.asOf || answer.detail) && <p class="s">{[answer.asOf, answer.detail].filter(Boolean).join(" · ")}</p>}
        {devLoaded && !devices.length && <a class="bt go" href="/app/add">Add a device</a>}
      </div>
      {summary && <p class="sr-only">{summary}</p>}
      {traffic && <StreamHero needs={active.length} />}
      {attError && <PanelError what="Health" message={attError} retry={() => void loadAttention()} />}

      {devError ? (
        <div class="pn">
          <PanelError what="Vitals" message={devError} retry={() => void load()} />
        </div>
      ) : (
        <ul class="vs" aria-label="Vitals">
          {vit.map((v) => (
            <li key={v.key}>
              <button type="button" class={v.tone} onClick={() => setVital(v)}>
                <small>{v.label}</small>
                <strong>{v.value}</strong>
                <small>{v.sub}</small>
              </button>
            </li>
          ))}
        </ul>
      )}

      <div class="grid12 home">
        <div class="w8 col">
        <Carousel servers={servers} onPick={setServer} />
        <section class="pn svcs" aria-label="Services" onKeyDown={arrowNav}>
          <div class="pn-h">
            <h2>Services</h2>
            <label class="finder">
              <Search size={16} aria-hidden="true" />
              <input
                ref={filter}
                type="search"
                placeholder="Filter services"
                aria-label="Filter services"
                value={q}
                onInput={(e) => setQ((e.target as HTMLInputElement).value)}
                onKeyDown={(e) => {
                  if (e.key === "Escape") {
                    setQ("");
                    (e.target as HTMLInputElement).blur();
                  }
                }}
              />
            </label>
          </div>
          <div class="groups">
            {GROUPS.map((g) => {
              const mine = shown.filter((t) => t.group === g);
              const failed = zoneErrors[g];
              if (!mine.length && !failed && !(g === CHECKS && svcLoaded && !terms.length)) return null;
              return (
                <section key={g} aria-label={g}>
                  <h3>{g}</h3>
                  {failed && <PanelError what={failed[0]} message={failed[1]} retry={() => void failed[2]()} />}
                  {mine.map((t) => <TileCard key={t.id} t={t} onInfo={setTile} />)}
                  {g === CHECKS && svcLoaded && !svcError && !mine.length && !terms.length && (
                    <p class="s">No stacks or checks yet. <a href="/app/apps">Open Docker</a>.</p>
                  )}
                </section>
              );
            })}
          </div>
          {terms.length > 0 && !shown.length && <p class="s err inline">Nothing matches “{q}”.</p>}
          <details class="mt" open={mode === "admin"} key={mode}>
            <summary>Maintenance tools</summary>
            <div>
              {MAINTENANCE.map((m) => (
                <div class="tile" key={m.href}>
                  <a href={m.href}>
                    <span>
                      <strong>{m.label}</strong>
                      <small>{m.note}</small>
                    </span>
                  </a>
                </div>
              ))}
            </div>
          </details>
        </section>

        {servers.some((d) => d.metrics?.disk) && (
          <section class="pn" aria-label="Disk space">
            <div class="pn-h"><h2>Disk space</h2><span class="s">How full each server is</span></div>
            <Tanks servers={servers} onPick={setServer} />
          </section>
        )}

        <section class="pn srv adm" aria-label="Servers">
          <div class="pn-h">
            <h2>Servers</h2>
            <a class="more" href="/app/devices">All devices →</a>
          </div>
          {devError ? (
            <PanelError what="Servers" message={devError} retry={() => void load()} />
          ) : !devLoaded ? (
            <p class="s err inline">Loading…</p>
          ) : !servers.length ? (
            <p class="s err inline">No managed servers yet. <a href="/app/add">Add one</a>.</p>
          ) : (
            <div class="tw">
              <table>
                <thead>
                  <tr><th>Server</th><th>State</th><th>CPU</th><th>Memory</th><th>Disk</th><th>Updates</th></tr>
                </thead>
                <tbody>
                  {servers.map((d) => (
                    <tr key={d.id}>
                      <td>
                        <a class="dev" href={`/app/devices/${encodeURIComponent(d.id)}`}>
                          <span>
                            {d.name}
                            <small>{d.this_server ? "this server" : d.address || d.vpn?.ip || ""}</small>
                          </span>
                        </a>
                      </td>
                      <td><St tone={d.state.tone}>{d.state.label}</St></td>
                      <td><MeterCell m={d.metrics?.cpu} /></td>
                      <td><MeterCell m={d.metrics?.mem} /></td>
                      <td><MeterCell m={d.metrics?.disk} /></td>
                      <td class="nw">{d.updates ? (d.updates.pending ? <span class="num">{d.updates.pending}{d.updates.reboot ? " · reboot" : ""}</span> : "Up to date") : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
        </div>

        <div class="w4 col">
        {first && (
          <section class={`pn first ${first.severity}`} aria-label="Fix this first">
            <div class="pn-h">
              <St tone={sevTone(first.severity)}>{SEV_LABEL[first.severity]}</St>
              <h2>Fix this first</h2>
            </div>
            <div class={firstUpdates ? "fx pair2" : "fx"}>
            <div>
              <h3>{first.title}</h3>
              <p>{first.detail}</p>
              <small>
                {first.subject}
                {first.since ? ` · ${ago(first.since)}` : ""}. OpsDesk keeps checking and clears this by itself once it is fixed.
              </small>
              <div class="acts">
                <FixButton item={first} label={firstUpdates ? "Review and install" : `Open ${first.subject}`} main />
                {first.dismissible && (
                  <button type="button" class="bt" disabled={busyId === first.id} onClick={() => void toggleDismiss(first.id, true)}>
                    Dismiss
                  </button>
                )}
              </div>
              <Explain kind="finding" subject={first.id} label="Explain this" />
            </div>
            {firstUpdates && <WaitingPackages id={firstUpdates} />}
            </div>
          </section>
        )}
        <AskPanel />
        <section class="pn needs-pn" aria-label="Needs you">
          <div class="pn-h">
            <h2>{first ? "Then these" : "Needs you"}</h2>
            <span class="s">{active.length ? (first ? `${active.length - 1} more` : `${active.length} open`) : ""}</span>
          </div>
          {actionErr && <p class="error" role="alert">{actionErr}</p>}
          {!active.length && !attError && (
            <p class="s err inline">{headline ? "Nothing needs you right now." : "Loading…"}</p>
          )}
          {first && !then.length && <p class="s err inline">Nothing else needs you.</p>}
          {then.length > 0 && (
            <ul class="rows">
              {then.map((item) => (
                <li class="needs" key={item.id}>
                  <span class={`sevdot ${sevTone(item.severity)}`} aria-hidden="true" />
                  <span class="two">
                    <strong>{item.title}</strong>
                    <small>
                      <span class="sr-only">{SEV_LABEL[item.severity]}: </span>
                      {item.detail || item.subject}
                    </small>
                  </span>
                  {item.dismissible && (
                    <button type="button" class="bt" disabled={busyId === item.id} onClick={() => void toggleDismiss(item.id, true)}>
                      Dismiss
                    </button>
                  )}
                  <FixButton item={item} label="Open" />
                </li>
              ))}
            </ul>
          )}
          {mode === "daily" && active.length > 5 && <p class="s err inline">{active.length - 5} more in Admin mode.</p>}
          {mode === "admin" && dismissed.length > 0 && (
            <details class="mt">
              <summary>Dismissed ({dismissed.length})</summary>
              <ul class="rows">
                {dismissed.map((item) => (
                  <li key={item.id}>
                    <span class="two">
                      <strong>{item.title}</strong>
                      <small>{item.subject}</small>
                    </span>
                    <button type="button" class="bt" disabled={busyId === item.id} onClick={() => void toggleDismiss(item.id, false)}>
                      Restore
                    </button>
                  </li>
                ))}
              </ul>
            </details>
          )}
        </section>

        <section class="pn adm" aria-label="Finish setting up">
          <div class="pn-h">
            <h2>Finish setting up</h2>
            <span class="s">{settings ? `${settings.parts.length - todo.length} of ${settings.parts.length} done` : ""}</span>
          </div>
          {todo.length ? (
            <ul class="rows">
              {todo.map((p) => (
                <li key={p.id}>
                  <span class="two">
                    <strong>{p.label}</strong>
                    <small>{p.state.detail || p.state.label}</small>
                  </span>
                  <a class="bt" href={`/app${p.path}`}>Open</a>
                </li>
              ))}
            </ul>
          ) : (
            <p class="s err inline">{settings ? "Every setting is in place." : "Loading…"}</p>
          )}
        </section>

        <section class="pn ppl" aria-label="Phones, laptops and others">
          <div class="pn-h">
            <h2>Phones, laptops and others</h2>
          </div>
          {devLoaded && !peers.length ? (
            <p class="s err inline">No devices on the VPN yet.</p>
          ) : (
            <div class="tw">
              <table>
                <thead>
                  <tr><th>Device</th><th>State</th></tr>
                </thead>
                <tbody>
                  {peers.slice(0, 8).map((d) => (
                    <tr key={d.id}>
                      <td>
                        <a class="dev" href={`/app/devices/${encodeURIComponent(d.id)}`}>
                          <span>
                            {d.name}
                            <small>{d.vpn?.ip}</small>
                          </span>
                        </a>
                      </td>
                      <td><St tone={d.state.tone}>{d.state.label}</St></td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {peers.length > 8 && <p class="s err inline"><a href="/app/devices">{peers.length - 8} more</a></p>}
            </div>
          )}
        </section>
        </div>
      </div>

      <Drawer open={liveTile !== null} title={liveTile?.label ?? ""} sub={liveTile ? `${liveTile.group}${liveTile.status ? ` · ${liveTile.status}` : ""}` : ""} onClose={() => setTile(null)}>
        {liveTile && (
          <>
            <dl class="facts">
              {liveTile.facts.map(([k, v]) => (
                <Fragment key={k}>
                  <dt>{k}</dt>
                  <dd class="num">{v}</dd>
                </Fragment>
              ))}
            </dl>
            <div class="drawer-actions">
              <a class="bt go" href={liveTile.href}>Open</a>
              {liveTile.copy && (
                <button type="button" class="bt" onClick={() => void copy(liveTile.copy!)}>
                  {copied === liveTile.copy ? "Copied" : "Copy address"}
                </button>
              )}
              <button
                type="button"
                class="bt"
                onClick={() => void Promise.all([load(), loadNetwork(), loadServices()])}
              >
                Refresh
              </button>
            </div>
          </>
        )}
      </Drawer>

      <ServerSheet d={servers.find((x) => x.id === server)} onClose={() => setServer("")} />

      <Drawer open={liveVital !== null} title={liveVital?.label ?? ""} sub={liveVital?.sub} onClose={() => setVital(null)}>
        {liveVital && (
          <>
            {liveVital.rows.length ? (
              <ul class="drawer-log">
                {liveVital.rows.map((r, i) => (
                  <li key={i}>
                    <span>{r.name}</span>
                    {r.metric ? (
                      <span class={`usage tone-${r.metric.tone}`}>
                        <Meter pct={r.metric.value} />
                        <strong class="num">{r.metric.label}</strong>
                      </span>
                    ) : (
                      <span class="num s">{r.text}</span>
                    )}
                  </li>
                ))}
              </ul>
            ) : (
              <p class="s">Nothing to list yet.</p>
            )}
            <div class="drawer-actions">
              <a class="bt go" href={liveVital.href}>Open</a>
            </div>
          </>
        )}
      </Drawer>
    </div>
  );
}
