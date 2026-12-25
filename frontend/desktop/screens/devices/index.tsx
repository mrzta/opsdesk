// Where machines live: all devices in one table, problems first and then by kind, with the same VPN bulk
// actions as the web page. Pressing a row opens the machine.
import { openVpnSection, useThisPhone } from "../../bridge";
import { Fragment } from "preact";
import { useCallback, useEffect, useMemo, useState } from "preact/hooks";
import { byGroup, DEVICE_GROUPS, deviceGroup, deviceKind, deviceLabel, shortUpdates } from "../../../src/device-groups";
import { call, read, saveText } from "../../../src/api";
import { ago } from "../../../src/format";
import { ask, sayWarnings } from "../../../src/modal";
import { useDevices, useTick, load } from "../../../src/store";
import type { Device } from "../../../src/types";
import { exitNote, readLinks, setExit, route, type Links } from "../network/data";
import { errText, toneClass } from "../../pieces";
import { goMachine, openPage } from "../../nav";
import { MachineMenu } from "../shelltools";
import { needsAttention, useDevicesHead } from "../../../src/views/devices-tabs";
import { PageHead } from "../../../src/page-head";
import "./devices.css";
import "./phone-machines.css";

type SortKey = "group" | "name" | "state" | "address" | "seen" | "updates" | "exit";
type Sort = { key: SortKey; down: boolean };
type Action = "disable" | "enable" | "expiry" | "rewrite-dns" | "remove";

const FILTERS = [
  ["all", "All"],
  ["attention", "Needs attention"],
  ["managed", "PCs & servers"],
  ["vpn", "Phones & laptops"],
] as const;

function address(d: Device): string {
  return d.vpn?.ip || d.address || "—";
}

function updateText(d: Device): string {
  return shortUpdates(d.updates);
}

function metricsText(d: Device): string {
  const m = d.metrics;
  return m ? `CPU ${m.cpu.label} · RAM ${m.mem.label} · Disk ${m.disk.label}` : "";
}

function updateSort(d: Device): number {
  return d.updates?.security ? 3 : d.updates?.reboot ? 2 : d.updates?.pending ? 1 : 0;
}

function RemoveConfirm({ count, close }: { count: number; close: (ok: boolean) => void }) {
  const [sure, setSure] = useState(false);
  return (
    <div class="dk-form">
      <p>Remove {count} device{count === 1 ? "" : "s"} and {count === 1 ? "its" : "their"} VPN keys for good. Managed servers are no longer managed.</p>
      <label class="dv-confirm"><input type="checkbox" checked={sure} onChange={(e) => setSure(e.currentTarget.checked)} /> I understand</label>
      <div class="dk-actions">
        <button type="button" class="dk-btn" onClick={() => close(false)}>Cancel</button>
        <button type="button" class="dk-btn danger" disabled={!sure} onClick={() => close(true)}>Remove</button>
      </div>
    </div>
  );
}

function ExpiryConfirm({ close }: { close: (date: string) => void }) {
  const [date, setDate] = useState("");
  return (
    <form class="dk-form" onSubmit={(e) => { e.preventDefault(); if (date) close(date); }}>
      <label class="dk-field"><span>End date</span><input type="date" required value={date} onInput={(e) => setDate(e.currentTarget.value)} /></label>
      <div class="dk-actions">
        <button type="button" class="dk-btn" onClick={() => close("")}>Cancel</button>
        <button type="submit" class="dk-btn primary" disabled={!date}>Set end date</button>
      </div>
    </form>
  );
}

export function Screen({ path: _path }: { path: string }) {
  const { devices, loaded, error } = useDevices();
  const phone = useThisPhone();
  const [filter, setFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<Sort>({ key: "group", down: false });
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [anchor, setAnchor] = useState("");
  const [links, setLinks] = useState<Links | null>(null);
  const [linksError, setLinksError] = useState("");
  const [action, setAction] = useState<Action>("disable");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [fail, setFail] = useState("");
  const [menu, setMenu] = useState<{ at: { x: number; y: number }; device: Device } | null>(null);
  const closeMenu = useCallback(() => setMenu(null), []);

  useTick(15);
  const loadLinks = useCallback(async () => {
    try {
      setLinks(await readLinks());
      setLinksError("");
    } catch (e) {
      setLinksError(errText(e));
    }
  }, []);
  useEffect(() => {
    void loadLinks();
  }, [loadLinks]);

  const head = useDevicesHead("list");
  const q = query.trim().toLowerCase();
  const rows = useMemo(() => devices.filter((d) =>
    (filter === "all" ||
      (filter === "attention" && needsAttention(d)) ||
      (filter === "managed" && d.managed) ||
      (filter === "vpn" && !d.managed)) &&
    (!q || [d.name, d.address, d.vpn?.ip, d.state.label].filter(Boolean).join(" ").toLowerCase().includes(q)),
  ).sort((a, b) => {
    if (phone && sort.key !== "group" && (a.vpn?.name === phone) !== (b.vpn?.name === phone)) return a.vpn?.name === phone ? -1 : 1;
    if (sort.key === "group") return byGroup(a, b);
    let av = 0, bv = 0;
    if (sort.key === "name") { av = a.name.toLowerCase().charAt(0).charCodeAt(0); bv = b.name.toLowerCase().charAt(0).charCodeAt(0); }
    if (sort.key === "state") { av = ["ok", "warn", "bad", "wait", "idle"].indexOf(a.state.tone); bv = ["ok", "warn", "bad", "wait", "idle"].indexOf(b.state.tone); }
    if (sort.key === "address") { av = 0; bv = 0; }
    if (sort.key === "seen") { av = a.vpn?.handshake || 0; bv = b.vpn?.handshake || 0; }
    if (sort.key === "updates") { av = updateSort(a); bv = updateSort(b); }
    if (sort.key === "exit") {
      av = a.vpn ? (links?.exits[a.vpn.name] ?? "").toLowerCase().charCodeAt(0) : -1;
      bv = b.vpn ? (links?.exits[b.vpn.name] ?? "").toLowerCase().charCodeAt(0) : -1;
    }
    let cmp = av === bv ? 0 : av < bv ? -1 : 1;
    if (sort.key === "name") cmp = a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
    if (sort.key === "address") cmp = address(a).localeCompare(address(b), undefined, { sensitivity: "base" });
    if (sort.key === "seen") cmp = (a.vpn?.handshake || 0) - (b.vpn?.handshake || 0);
    if (sort.key === "exit") cmp = (a.vpn ? links?.exits[a.vpn.name] ?? "" : "").localeCompare(
      b.vpn ? links?.exits[b.vpn.name] ?? "" : "",
      undefined,
      { sensitivity: "base" },
    );
    return sort.down ? -cmp : cmp;
  }), [devices, filter, q, sort, links, phone]);

  useEffect(() => {
    setPicked((old) => new Set([...old].filter((name) => devices.some((d) => d.vpn?.name === name))));
  }, [devices]);

  async function exportCsv() {
    setFail(""); setNotice("");
    try {
      const r = await read<{ csv_text: string }>("clients.export_csv");
      saveText("opsdesk-devices.csv", r.csv_text);
    } catch (e) { setFail(errText(e)); }
  }

  async function apply(actionToRun: Action, names: string[]) {
    if (!names.length) return;
    setFail(""); setNotice("");
    let expiry = "";
    if (actionToRun === "expiry") {
      expiry = await ask<string>("Set an end date", (close) => <ExpiryConfirm close={(date) => close(date)} />) ?? "";
      if (!expiry) return;
    }
    if (actionToRun === "remove") {
      const ok = await ask<boolean>("Remove selected devices?", (close) => <RemoveConfirm count={names.length} close={close} />);
      if (!ok) return;
    }
    setBusy(true);
    try {
      const r = await call<{ results: { name: string; ok: boolean; error: string; warnings?: string[] }[] }>("clients.bulk", {
        action: actionToRun, names,
        ...(actionToRun === "expiry" ? { expiry: "at", at: `${expiry}T23:59` } : {}),
        ...(actionToRun === "remove" ? { confirm: String(names.length) } : {}),
      });
      sayWarnings(r.results.flatMap((x) => x.warnings ?? []));
      await load();
      const bad = r.results.filter((x) => !x.ok);
      if (bad.length) setFail(bad.map((x) => `${x.name}: ${x.error}`).join("; "));
      else setNotice(`Done. ${names.length} device${names.length === 1 ? "" : "s"} changed.`);
      setPicked(new Set());
    } catch (e) { setFail(errText(e)); }
    finally { setBusy(false); }
  }

  function rowClick(e: MouseEvent, d: Device) {
    // A plain press opens the machine; Ctrl, Shift and the box select.
    if (!e.ctrlKey && !e.metaKey && !e.shiftKey) return goMachine(d.id);
    if (!d.vpn) return;
    const name = d.vpn.name;
    if (e.shiftKey && anchor) {
      const start = rows.findIndex((x) => x.vpn?.name === anchor);
      const end = rows.findIndex((x) => x.vpn?.name === name);
      if (start >= 0 && end >= 0) {
        const next = new Set(picked);
        for (const x of rows.slice(Math.min(start, end), Math.max(start, end) + 1)) if (x.vpn) next.add(x.vpn.name);
        setPicked(next);
      }
    } else if (e.ctrlKey || e.metaKey) {
      const next = new Set(picked);
      next.has(name) ? next.delete(name) : next.add(name);
      setPicked(next); setAnchor(name);
    }
  }

  function toggle(name: string) {
    const next = new Set(picked);
    next.has(name) ? next.delete(name) : next.add(name);
    setPicked(next); setAnchor(name);
  }

  function openMenu(e: MouseEvent, d: Device) {
    e.preventDefault();
    if (d.vpn) setPicked(new Set([d.vpn.name]));
    setMenu({ at: { x: e.clientX, y: e.clientY }, device: d });
  }

  async function changeExit(d: Device, node: string) {
    if (!d.vpn) return;
    setBusy(true); setFail(""); setNotice("");
    try {
      const r = await setExit(d.vpn.name, node);
      setNotice(exitNote(d.name, node, r.new_config));
      try {
        setLinks(await readLinks());
        setLinksError("");
      } catch (e) { setLinksError(errText(e)); }
    } catch (e) { setFail(errText(e)); }
    finally { setBusy(false); }
  }

  function sortBy(key: SortKey) {
    setSort((old) => ({ key, down: old.key === key ? !old.down : false }));
  }

  function th(key: SortKey, label: string, className = "") {
    return <th class={className} aria-sort={sort.key === key ? (sort.down ? "descending" : "ascending") : "none"}><button type="button" class="dv-sort" onClick={() => sortBy(key)}>{label}{sort.key === key ? (sort.down ? " ▼" : " ▲") : ""}</button></th>;
  }

  const selectedNames = [...picked];
  const hasExits = !!links && (links.nodes.some((n) => n.exit) || Object.keys(links.exits).length > 0);
  return (
    <div class="dk-page dv-screen" onKeyDown={(e) => {
      if (e.target instanceof HTMLInputElement || e.target instanceof HTMLSelectElement) return;
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "a") {
        e.preventDefault();
        setPicked(new Set(rows.filter((d) => d.vpn).map((d) => d.vpn!.name)));
      }
      if (e.key === "Escape") setPicked(new Set());
      if (e.key === "Delete" && picked.size) void apply("remove", selectedNames);
    }}>
      <PageHead {...head} actions={<button type="button" class="dk-btn" onClick={() => void exportCsv()} disabled={!devices.length}>Export CSV</button>} />

      <div class="dv-find">
        <div class="dv-tabs" role="group" aria-label="Show">
          {FILTERS.map(([key, label]) => <button type="button" key={key} aria-pressed={filter === key} onClick={() => setFilter(key)}>
            {label}<span>{devices.filter((d) => key === "all" || (key === "attention" && needsAttention(d)) || (key === "managed" && d.managed) || (key === "vpn" && !d.managed)).length}</span>
          </button>)}
        </div>
        <div class="dv-findrow">
          <input type="search" class="dv-search" aria-label="Find a device" placeholder="Find a device" value={query} onInput={(e) => setQuery(e.currentTarget.value)} />
          <div class="dv-phone-sort">
            <span>Sort</span>
            <select aria-label="Sort devices" value={sort.key} onChange={(e) => setSort({ key: e.currentTarget.value as SortKey, down: false })}>
              <option value="group">Problems first</option>
              <option value="name">Name</option>
              <option value="state">State</option>
              <option value="address">Address</option>
              <option value="seen">Last seen</option>
              <option value="updates">Updates</option>
              {hasExits && <option value="exit">Exit node</option>}
            </select>
            <button type="button" class={`dk-btn dv-reverse${sort.down ? " primary" : ""}`} aria-pressed={sort.down} onClick={() => setSort((old) => ({ ...old, down: !old.down }))}>Reverse</button>
          </div>
        </div>
      </div>

      {picked.size > 0 && (
        <div class="dv-bulk" aria-label="Change selected devices">
          <strong>{picked.size} selected</strong>
          <select aria-label="Bulk action" value={action} onChange={(e) => setAction(e.currentTarget.value as Action)}>
            <option value="disable">Turn off</option><option value="enable">Turn on</option><option value="expiry">Set an end date</option>
            <option value="rewrite-dns">Update their DNS</option><option value="remove">Remove</option>
          </select>
          <button type="button" class={`dk-btn${action === "remove" ? " danger" : ""}`} disabled={busy} onClick={() => void apply(action, selectedNames)}>Apply</button>
          <button type="button" class="dv-clear" onClick={() => setPicked(new Set())}>Clear</button>
        </div>
      )}
      {error && (
        <p class="dk-err" role="alert">
          {error}{" "}
          <button type="button" class="dk-link" onClick={() => void load()}>Try again</button>
        </p>
      )}
      {linksError && (
        <p class="dk-err" role="alert">
          {linksError}{" "}
          <button type="button" class="dk-link" onClick={() => void loadLinks()}>Try again</button>
        </p>
      )}
      {fail && <p class="dk-err" role="alert">{fail}</p>}
      {notice && <p class="dk-ok" role="status">{notice}</p>}
      {!loaded && !error && <p class="dk-muted" role="status">Loading devices…</p>}
      {loaded && !rows.length && (
        <div class="dk-part">
          <p class="dk-muted">{devices.length ? "No devices match." : "No devices yet."}</p>
          {!devices.length && <button type="button" class="dk-btn primary" onClick={() => openPage("/add")}>Add a device</button>}
        </div>
      )}

      {sort.key !== "group" && <button type="button" class="dv-clear" onClick={() => setSort({ key: "group", down: false })}>Problems first</button>}

      {!!rows.length && (
        <div class="dv-tablebox">
          <table class="dv-table">
            <thead><tr>{th("name", "Device")}<th class="dv-wide">What it is</th>{th("state", "State", "dv-wide")}{th("address", "Address", "dv-address")}{th("seen", "Last seen", "dv-seen")}{th("updates", "Updates", "dv-updates")}{hasExits && th("exit", "Exit node", "dv-exit")}</tr></thead>
            <tbody>
              {rows.map((d, i) => {
                const v = d.vpn;
                const here = !!phone && v?.name === phone;
                const selected = !!v && picked.has(v.name);
                const r = v && links?.devices.some((x) => x.name === v.name) ? route(links, v.name) : null;
                const exits = links?.nodes.filter((n) => n.exit) ?? [];
                const online = v?.handshake ? Date.now() / 1000 - v.handshake < 180 : !v && d.state.tone === "ok";
                const head = sort.key === "group" && (i === 0 || deviceGroup(rows[i - 1]) !== deviceGroup(d));
                return (<Fragment key={d.id}>
                  {head && <tr key={`head-${deviceGroup(d)}`} class="dv-group"><th colSpan={hasExits ? 7 : 6} scope="colgroup">{DEVICE_GROUPS[deviceGroup(d)]}</th></tr>}
                  <tr key={d.id} data-row tabIndex={0} aria-selected={selected} class={selected ? "dv-selected" : ""}
                    onClick={(e) => rowClick(e, d)}
                    onContextMenu={(e) => openMenu(e, d)}
                    onKeyDown={(e) => {
                      if (e.target !== e.currentTarget) return;
                      if (e.key === "Enter") goMachine(d.id);
                      if (e.key === " " && v) (e.preventDefault(), toggle(v.name));
                      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
                        e.preventDefault();
                        const to = Math.max(0, Math.min(rows.length - 1, i + (e.key === "ArrowDown" ? 1 : -1)));
                        (e.currentTarget.parentElement?.querySelectorAll<HTMLElement>("[data-row]")[to])?.focus();
                      }
                    }}>
                    <td title={d.name}>
                      {v && <label class="dv-pickbox" onClick={(e) => e.stopPropagation()}><input type="checkbox" class="dv-pick" aria-label={`Select ${d.name}`} checked={selected} onChange={() => toggle(v.name)} /></label>}
                      <span class={`dv-dot ${toneClass(d.state.tone)}`} aria-hidden="true" /><strong>{deviceLabel(d, devices)}</strong>
                      <small class="dv-kind">{[deviceKind(d), metricsText(d)].filter(Boolean).join(" · ")}{here && <span class="dv-thisphone">This phone</span>}</small>
                      <button
                        type="button"
                        class="dv-touch-actions"
                        aria-label={`Actions for ${d.name}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          const rect = e.currentTarget.getBoundingClientRect();
                          openMenu({ preventDefault: () => {}, clientX: rect.left, clientY: rect.bottom } as unknown as MouseEvent, d);
                        }}
                      >
                        Actions
                      </button>
                    </td>
                    <td class="dv-wide">{deviceKind(d)}</td>
                    <td class="dv-wide" data-label="State"><span class={`dv-state ${toneClass(d.state.tone)}`}>{d.state.label}</span></td>
                    <td class="dv-address" data-label="Address" title={address(d)}>{address(d)}</td>
                    <td class="dv-seen" data-label="Last seen" title={v?.handshake ? new Date(v.handshake * 1000).toLocaleString() : "Never"}>{online ? "Online" : v?.handshake ? ago(v.handshake) : v ? "Never" : "—"}</td>
                    <td class="dv-updates" data-label="Updates" title={updateText(d)}>{updateText(d)}</td>
                    {hasExits && (
                      <td class="dv-exit" data-label="Exit node" onClick={(e) => e.stopPropagation()} onDblClick={(e) => e.stopPropagation()}>
                        {here ? (
                          <button type="button" class="dv-thisexit" data-stay aria-label={`Exit node of this phone: ${r?.at || "none"}. Change it`} onClick={openVpnSection}>
                            <span>{r?.at || "No exit node"}</span>
                            <span class="dv-muted">Change</span>
                          </button>
                        ) : v && r && (exits.length > 0 || r.at) ? (
                          <select aria-label={`Exit node for ${d.name}`} value={r.at} disabled={busy} onChange={(e) => void changeExit(d, e.currentTarget.value)}>
                            <option value="">No exit node</option>
                            {r.at && !exits.some((n) => n.name === r.at) && <option value={r.at}>{r.at} (gone)</option>}
                            {exits.map((n) => <option key={n.name} value={n.name}>{n.lost ? `${n.name} (not answering)` : n.name}</option>)}
                          </select>
                        ) : <span class="dv-muted">—</span>}
                      </td>
                    )}
                  </tr>
                </Fragment>);
              })}
            </tbody>
          </table>
        </div>
      )}

      {menu && <MachineMenu device={menu.device} at={menu.at} onClose={closeMenu} />}
    </div>
  );
}
