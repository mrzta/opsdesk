// Public DNS records in one Cloudflare zone: search, filters, selection, row menu and right-click.
import { useCallback, useEffect, useState } from "preact/hooks";
import { MoreHorizontal } from "lucide-preact";
import { read } from "../../../api";
import { Skeleton } from "../../../ui";
import { St } from "../../dash/bits";
import { errMessage, op, Status } from "../common";
import { type MenuAt, type MenuItem, PopMenu } from "../../files/menu";
import { askDelete, openRecordForm } from "./record-form";
import {
  type CfRecord,
  type CfZone,
  type CloudflareChangeResult,
  displayName,
  isEditable,
  isProxyType,
  recordMainValue,
  recordNotes,
  recordWarns,
  ttlLabel,
  withoutWarn,
} from "./data";
import { useCheckAgain, useDomainsChanged } from "./use-domains";

type Filter = "all" | "addresses" | "mail" | "text" | "other";
type StatusLine = { text: string; id?: string; error?: boolean };

const FILTER_LABELS: Record<Filter, string> = {
  all: "All",
  addresses: "Addresses",
  mail: "Mail",
  text: "Text",
  other: "Other",
};

function category(rec: CfRecord): Filter {
  const type = rec.type.toUpperCase();
  if (["A", "AAAA", "CNAME"].includes(type)) return "addresses";
  if (type === "MX" || (rec.warn || []).includes("mail")) return "mail";
  if (type === "TXT") return "text";
  return "other";
}

function matches(rec: CfRecord, zone: string, q: string, filter: Filter): boolean {
  if (filter !== "all") {
    if (filter === "mail") {
      if (rec.type.toUpperCase() !== "MX" && !(rec.warn || []).includes("mail")) return false;
    } else if (category(rec) !== filter && !(filter === "text" && rec.type.toUpperCase() === "TXT")) {
      return false;
    }
  }
  if (!q) return true;
  const hay = [
    rec.type,
    rec.name,
    displayName(rec, zone),
    recordMainValue(rec),
    rec.comment || "",
    ...(rec.warn || []),
  ]
    .join(" ")
    .toLowerCase();
  return hay.includes(q);
}

export function RecordsTab({ zone, onCount }: { zone: CfZone; onCount: (zone: string, n: number) => void }) {
  const [records, setRecords] = useState<CfRecord[] | null>(null);
  const [loadError, setLoadError] = useState("");
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [limit, setLimit] = useState(100);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [menu, setMenu] = useState<MenuAt | null>(null);
  const [status, setStatus] = useState<StatusLine>({ text: "" });
  const [busy, setBusy] = useState(false);
  const canEdit = zone.can_edit !== false;

  const load = useCallback(async (fresh = false) => {
    try {
      const r = await read<{ zone: CfZone; records: CfRecord[] }>("cloudflare.records", { zone: zone.name, ...(fresh && { fresh }) });
      setRecords(r.records);
      onCount(zone.name, r.records.length);
      setLoadError("");
    } catch (e) {
      setLoadError(errMessage(e));
    }
  }, [zone.name]);

  useEffect(() => {
    void load();
  }, [load]);

  useDomainsChanged(load);
  useCheckAgain(load);

  useEffect(() => {
    setLimit(100);
  }, [q, filter]);

  async function applyResult(result: CloudflareChangeResult, message: string) {
    setStatus({ text: message, id: result.id });
    setSelected(new Set());
    await load();
  }

  async function undoChange(id: string) {
    setBusy(true);
    setStatus({ text: "" });
    try {
      await op<CloudflareChangeResult>("cloudflare.undo", { zone: zone.name, change: id });
      setStatus({ text: "Undone." });
      setSelected(new Set());
      await load();
    } catch (e) {
      setStatus({ text: errMessage(e), error: true });
    } finally {
      setBusy(false);
    }
  }

  async function deleteRecords(recs: CfRecord[]) {
    if (!recs.length) return;
    const yes = await askDelete(recs, zone.name);
    if (!yes) return;
    setBusy(true);
    setStatus({ text: "" });
    try {
      const changes = recs.map((r) => ({ do: "delete", id: r.id, before: withoutWarn(r) }));
      const result = await op<CloudflareChangeResult>("cloudflare.change", { zone: zone.name, changes });
      await applyResult(result, recs.length === 1 ? `Deleted ${recs[0].name}.` : `Deleted ${recs.length} records.`);
    } catch (e) {
      setStatus({ text: errMessage(e), error: true });
    } finally {
      setBusy(false);
    }
  }

  async function setProxy(on: boolean) {
    const targets = records?.filter((r) => selected.has(r.id)) ?? [];
    if (!targets.length || !targets.every((r) => isProxyType(r.type))) return;
    const own = on ? targets.find((r) => !r.proxied && (r.warn || []).includes("opsdesk")) : undefined;
    if (own) {
      setStatus({ text: `${own.name} is used by OpsDesk or your VPN, which cannot go through Cloudflare. Leave it out and try again.`, error: true });
      return;
    }
    const changes = targets
      .map((r) => {
        const rec: Record<string, unknown> = {};
        if (!!r.proxied !== on) rec.proxied = on;
        if (on && r.ttl !== 1) rec.ttl = 1;
        if (!Object.keys(rec).length) return null;
        return { do: "update", id: r.id, before: withoutWarn(r), record: rec };
      })
      .filter((x): x is { do: string; id: string; before: Omit<CfRecord, "warn">; record: Record<string, unknown> } => !!x);
    if (!changes.length) {
      setStatus({ text: on ? "They are already proxied." : "They are already DNS only." });
      return;
    }
    setBusy(true);
    setStatus({ text: "" });
    try {
      const result = await op<CloudflareChangeResult>("cloudflare.change", { zone: zone.name, changes });
      await applyResult(result, on ? `Proxied ${changes.length} record${changes.length === 1 ? "" : "s"}.` : `Set ${changes.length} record${changes.length === 1 ? "" : "s"} to DNS only.`);
    } catch (e) {
      setStatus({ text: errMessage(e), error: true });
    } finally {
      setBusy(false);
    }
  }

  function copyValue(rec: CfRecord) {
    const value = recordMainValue(rec);
    const p = navigator.clipboard?.writeText(value);
    if (p) {
      p.then(
        () => setStatus({ text: `Copied ${value}.` }),
        () => setStatus({ text: "The browser would not copy it. Select the value and copy it.", error: true }),
      );
    } else {
      setStatus({ text: "The browser would not copy it. Select the value and copy it.", error: true });
    }
  }

  function openForm(mode: "create" | "edit" | "duplicate", rec?: CfRecord) {
    void openRecordForm({
      zone: zone.name,
      mode,
      record: rec,
      onSaved: async (result, message) => {
        await applyResult(result, message);
      },
    });
  }

  function openMenuAt(rec: CfRecord, x: number, y: number) {
    const items: MenuItem[] = [];
    if (canEdit && isEditable(rec.type)) {
      items.push({ label: "Edit", run: () => openForm("edit", rec) });
      items.push({ label: "Duplicate", run: () => openForm("duplicate", rec) });
    }
    items.push({ label: "Copy value", run: () => copyValue(rec) });
    if (canEdit && isEditable(rec.type)) {
      items.push(null, { label: "Delete", danger: true, run: () => void deleteRecords([rec]) });
    }
    setMenu({ x, y, title: rec.name, items });
  }

  const all = records ?? [];
  const counts: Record<Filter, number> = { all: all.length, addresses: 0, mail: 0, text: 0, other: 0 };
  for (const rec of all) {
    const type = rec.type.toUpperCase();
    if (["A", "AAAA", "CNAME"].includes(type)) counts.addresses++;
    if (type === "MX" || (rec.warn || []).includes("mail")) counts.mail++;
    if (type === "TXT") counts.text++;
    if (!["A", "AAAA", "CNAME", "MX", "TXT"].includes(type) && !(rec.warn || []).includes("mail")) counts.other++;
  }
  const activeFilter: Filter = filter !== "all" && counts[filter] === 0 ? "all" : filter;
  const needle = q.trim().toLowerCase();
  const filtered = all.filter((r) => matches(r, zone.name, needle, activeFilter));
  const visible = filtered.slice(0, limit);
  const selectedRecords = all.filter((r) => selected.has(r.id));
  const allProxy = selectedRecords.length > 0 && selectedRecords.every((r) => isProxyType(r.type));
  const allVisibleSelected = visible.length > 0 && visible.every((r) => selected.has(r.id));
  const filterKeys: Filter[] = ["all", "addresses", "mail", "text", "other"];

  function toggle(id: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  return (
    <section class="pn dom-panel" aria-label="Public records">
      <div class="pn-h">
        <h2 class="ph-section">Records</h2>
        {canEdit && <button type="button" class="btn dom-add-one" onClick={() => openForm("create")}>Add a record</button>}
      </div>
      {!canEdit && <p class="dom-readonly">This key can only read. To change records, add a key with DNS: Edit.</p>}
      <div class="dom-bar">
        <input
          type="search"
          class="dom-search"
          placeholder="Search name or value"
          aria-label="Search name or value"
          value={q}
          onInput={(e) => setQ(e.currentTarget.value)}
        />
        {all.length > 0 && (
          <div class="seg wrap dom-filters" role="group" aria-label="Kind of record">
            {filterKeys.filter((k) => k === "all" || counts[k] > 0).map((k) => (
              <button key={k} type="button" aria-pressed={activeFilter === k} onClick={() => setFilter(k)}>
                {k === "all" ? `${FILTER_LABELS[k]} ${counts.all}` : FILTER_LABELS[k]}
              </button>
            ))}
          </div>
        )}
      </div>
      {status.text && (
        <div class="dom-status">
          <Status error={status.error ? status.text : ""} note={status.error ? "" : status.text} />
          {status.id && !status.error && (
            <button type="button" class="bt" disabled={busy} onClick={() => void undoChange(status.id!)}>Undo</button>
          )}
        </div>
      )}
      {canEdit && selected.size > 0 && (
        <div class="dom-selbar" role="toolbar" aria-label="Selected records">
          <strong>{selected.size} selected</strong>
          <button type="button" class="bt" disabled={busy} onClick={() => void deleteRecords(selectedRecords)}>Delete</button>
          {allProxy && (
            <>
              <button type="button" class="bt" disabled={busy} onClick={() => void setProxy(true)}>Proxied</button>
              <button type="button" class="bt" disabled={busy} onClick={() => void setProxy(false)}>DNS only</button>
            </>
          )}
          <button type="button" class="bt secondary" disabled={busy} onClick={() => setSelected(new Set())}>Clear</button>
        </div>
      )}
      {loadError && (
        <p class="pad error" role="alert">
          {loadError} <button type="button" class="btn-link" onClick={() => void load()}>Try again</button>
        </p>
      )}
      {!records && !loadError && <div class="pb"><Skeleton rows={4} label="Reading public records" /></div>}
      {records && (
        <div class="dom-tw">
          <table class="dom-table">
            <thead>
              <tr>
                {canEdit && (
                  <th class="dom-chk">
                    <input
                      type="checkbox"
                      aria-label="Select all shown records"
                      checked={allVisibleSelected}
                      onChange={() =>
                        setSelected((prev) => {
                          const next = new Set(prev);
                          for (const r of visible) {
                            if (allVisibleSelected) next.delete(r.id);
                            else next.add(r.id);
                          }
                          return next;
                        })
                      }
                    />
                  </th>
                )}
                <th>Type</th>
                <th>Name</th>
                <th>Value</th>
                <th>Traffic</th>
                <th class="dom-hide">TTL</th>
                <th><span class="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              {visible.map((rec) => {
                const warns = recordWarns(rec);
                const notes = recordNotes(rec);
                const type = rec.type.toUpperCase();
                return (
                  <tr
                    key={rec.id}
                    class="dom-row"
                    onContextMenu={(e) => {
                      e.preventDefault();
                      openMenuAt(rec, e.clientX, e.clientY);
                    }}
                  >
                    {canEdit && (
                      <td class="dom-chk">
                        <input type="checkbox" aria-label={`Select ${rec.name}`} checked={selected.has(rec.id)} onChange={() => toggle(rec.id)} />
                      </td>
                    )}
                    <td><span class="dom-ty">{rec.type}</span></td>
                    <td class="dom-nm">
                      <strong>{displayName(rec, zone.name)}</strong>
                      {warns.map((w) => <span class="dom-note" key={w}>{w}</span>)}
                    </td>
                    <td class="dom-val">
                      <span class="mono">{recordMainValue(rec) || "—"}</span>
                      {notes.map((n) => <span class="dom-note" key={n}>{n}</span>)}
                    </td>
                    <td class="dom-tr">
                      {rec.proxied ? <St tone="ok">Proxied</St> : isProxyType(type) ? <St tone="idle">DNS only</St> : ""}
                    </td>
                    <td class="dom-hide">{ttlLabel(rec.ttl)}</td>
                    <td class="dom-more-cell">
                      <button
                        type="button"
                        class="bt dom-more"
                        aria-label={`Actions for ${displayName(rec, zone.name)}`}
                        onClick={(e) => {
                          const r = e.currentTarget.getBoundingClientRect();
                          openMenuAt(rec, r.right - 208, r.bottom + 4);
                        }}
                      >
                        <MoreHorizontal size={18} aria-hidden="true" />
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {!visible.length && (
            <p class="dom-empty">
              {all.length ? "No record matches." : "No public records in this domain yet."}
            </p>
          )}
        </div>
      )}
      {filtered.length > visible.length && (
        <div class="dom-showmore">
          <button type="button" class="bt" onClick={() => setLimit((n) => n + 100)}>Show more</button>
          <span class="s">{visible.length} of {filtered.length} shown</span>
        </div>
      )}
      {menu && <PopMenu at={menu} onClose={() => setMenu(null)} />}
    </section>
  );
}
