// One host's storage: a table of every store, and the chosen one's files (backups, ISOs, templates).
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { ago, bytes } from "../../format";
import {
  contentKindLabel, pctTone, storageTypeLabel, usePveHostJobs,
  type PveContentItem, type PveStats,
} from "./data";
import { openDeleteBackup } from "./restore";
import { Menu, menuPoint, moveRows, type MenuAt } from "./menu";
import { Meter, Nothing, State, Wait } from "./bits";
import { failText } from "../../crash";

const KINDS = ["backup", "iso", "vztmpl"] as const;

export function Storage({ hostId, node, stats, statsError, changed }: {
  hostId: string; node: string; stats: PveStats | null; statsError: string; changed: () => void;
}) {
  const [picked, setPicked] = useState("");
  const [items, setItems] = useState<Record<string, PveContentItem[]>>({});
  const [error, setError] = useState("");
  const [n, setN] = useState(0);
  const [menu, setMenu] = useState<MenuAt | null>(null);
  usePveHostJobs(hostId, () => setN((x) => x + 1));
  const list = stats?.storages ?? [];
  const current = list.find((s) => s.storage === picked) ?? list[0];
  const kindsOf = (content: string) => (content || "").split(",").map((x) => x.trim()).filter(Boolean);
  const key = current ? `${current.node || node}/${current.storage}/${current.content}` : "";
  useEffect(() => {
    let stop = false;
    setItems({});
    setError("");
    if (!current) return;
    const wanted = KINDS.filter((k) => kindsOf(current.content).includes(k));
    if (!wanted.length) return;
    void (async () => {
      const out: Record<string, PveContentItem[]> = {};
      let first = "";
      for (const kind of wanted) {
        try {
          const r = await read<{ items: PveContentItem[] }>("proxmox.content", { host_id: hostId, node: current.node || node, storage: current.storage, content: kind });
          out[kind] = r.items;
        } catch (e) {
          first ||= failText(e);
        }
      }
      if (!stop) {
        setItems(out);
        setError(first);
      }
    })();
    return () => {
      stop = true;
    };
  }, [key, n]);
  if (!stats && !statsError) return <Wait what="storage" />;
  if (statsError && !stats) return <p class="dk-err" role="alert">{statsError}</p>;
  if (!list.length) return <Nothing title="No storage found">This Proxmox host did not list any storage.</Nothing>;
  const pct = current && current.total ? (100 * current.used) / current.total : 0;
  const groups = current ? KINDS.filter((k) => kindsOf(current.content).includes(k)) : [];
  return (
    <div class="px-stack">
      {statsError && <p class="px-warn">Live figures did not load: {statsError}</p>}
      <table class="px-table" onKeyDown={moveRows}>
        <thead>
          <tr><th>Storage</th><th>Type</th><th class="px-c-meter">Used</th><th>State</th><th class="px-opt">Kinds</th></tr>
        </thead>
        <tbody>
          {list.map((s) => {
            const p = s.total ? (100 * s.used) / s.total : 0;
            const on = current?.storage === s.storage && current?.node === s.node;
            return (
              <tr
                key={`${s.node}/${s.storage}`}
                data-row
                class={on ? "on" : ""}
                tabIndex={on ? 0 : -1}
                aria-selected={on}
                onClick={() => setPicked(s.storage)}
                onFocus={() => setPicked(s.storage)}
              >
                <td title={s.storage}>{s.storage}</td>
                <td data-label="Type">{storageTypeLabel(s.type)}</td>
                <td class="px-c-meter" data-label="Used"><Meter value={p} text={`${Math.round(p)}%`} tone={pctTone(p)} /></td>
                <td data-label="State"><State tone={s.status === "available" ? "ok" : "bad"}>{s.status === "available" ? "Available" : s.status || "Unavailable"}</State></td>
                <td class="px-opt px-cut" data-label="Kinds">{kindsOf(s.content).map(contentKindLabel).join(", ") || "—"}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {current && (
        <section class="px-section" aria-label={`Files on ${current.storage}`}>
          <div class="px-head">
            <h2 class="ph-section">{current.storage}</h2>
            <State tone={current.status === "available" ? "ok" : "bad"}>{current.status === "available" ? "Available" : current.status || "Unavailable"}</State>
            <span class="dk-muted">{storageTypeLabel(current.type)}</span>
          </div>
          <p class="px-figrow">
            <span>Used</span>
            <Meter value={pct} text={`${bytes(current.used)} of ${bytes(current.total)}`} tone={pctTone(pct)} />
            <span>Kinds</span>
            <span>{kindsOf(current.content).map(contentKindLabel).join(", ") || "—"}</span>
          </p>
          {error && <p class="dk-err" role="alert">{error}</p>}
          {groups.length === 0 && <p class="dk-muted">This storage holds no backups, system images or container templates.</p>}
          {groups.map((kind) => {
            const rows = items[kind];
            return (
              <div class="px-group" key={kind}>
                <div class="px-head">
                  <h4>{contentKindLabel(kind)}</h4>
                  <span class="dk-muted">{rows ? `${rows.length} ${rows.length === 1 ? "file" : "files"}` : "…"}</span>
                </div>
                {rows && rows.length === 0 && <p class="dk-muted">None.</p>}
                {rows && rows.length > 0 && (
                  <ul class="px-rows">
                    {rows.map((it) => (
                      <li
                        key={it.volid}
                        onContextMenu={(e) => {
                          if (kind !== "backup" || it.protected) return;
                          e.preventDefault();
                          const at = menuPoint(e);
                          setMenu({
                            ...at,
                            title: it.name,
                            items: [{ label: "Delete backup…", danger: true, run: () => openDeleteBackup({ hostId, node: current.node || node, storage: current.storage, item: it, onDone: () => { setN((x) => x + 1); changed(); } }) }],
                          });
                        }}
                      >
                        <span class="px-two">
                          <strong class="px-mono">{it.name}</strong>
                          <small>{bytes(it.size)}{it.ctime ? ` · ${ago(it.ctime)}` : ""}{it.protected ? " · Protected" : ""}</small>
                        </span>
                        <span class="px-acts">
                          {kind === "backup" && !it.protected && (
                            <button type="button" class="dk-btn danger" onClick={() => openDeleteBackup({
                              hostId, node: current.node || node, storage: current.storage, item: it,
                              onDone: () => { setN((x) => x + 1); changed(); },
                            })}>Delete</button>
                          )}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            );
          })}
          <p class="dk-muted">Backups can be deleted here. System images and container templates are kept as they are; there is no delete for them.</p>
        </section>
      )}
      {menu && <Menu at={menu} onClose={() => setMenu(null)} />}
    </div>
  );
}
