// One finding that needs you: what it is, where to open it, and Later when the server can dismiss it.
import { Info, TriangleAlert } from "lucide-preact";
import { useState } from "preact/hooks";
import { call } from "../src/api";
import { loadAttention, useDevices } from "../src/store";
import type { AttentionItem, AttentionTarget } from "../src/types";
import { goHome, goMachine, openPage } from "./nav";
import { errText, toneClass } from "./pieces";
import { removeMachine } from "./remove-machine";
import "./attention.css";

const RANK: Record<string, number> = { critical: 0, warning: 1, info: 2 };

export function sortForYou(items: AttentionItem[]): AttentionItem[] {
  return [...items].sort(
    (a, b) => (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9) || (a.since || 0) - (b.since || 0) || a.id.localeCompare(b.id),
  );
}

/** Open the exact place a finding points at: our machine page for a device overview, the shared page for the rest. */
export function openTarget(target: AttentionTarget) {
  const path = String(target.url || "").replace(/^\/app(?=\/|$)/, "");
  if (target.kind === "device") {
    const own = `/devices/${encodeURIComponent(target.id)}`;
    if (path === own || path === `/devices/${target.id}`) {
      goMachine(target.id);
      return;
    }
  }
  openPage(path);
}

export function AttentionList({ items, onChanged }: { items: AttentionItem[]; onChanged?: () => void }) {
  return (
    <div class="dk-todos">
      {items.map((item) => (
        <AttentionRow key={item.id} item={item} onChanged={onChanged} />
      ))}
    </div>
  );
}

function AttentionRow({ item, onChanged }: { item: AttentionItem; onChanged?: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const soft = toneClass(item.tone);
  // A machine deleted in Proxmox has nothing left to open: it can only be removed here too.
  const { devices } = useDevices();
  const gone = item.id.endsWith(":gone") && item.target.kind === "device" ? devices.find((d) => d.id === (item.target as { id: string }).id) : undefined;

  async function later() {
    setBusy(true);
    setError("");
    try {
      await call("insights.dismiss", { id: item.id });
      await loadAttention();
      onChanged?.();
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <article class="dk-todo" aria-label={item.title}>
      <span class={`dk-ticon ${soft}`}>
        {soft === "bad" || soft === "warn" ? (
          <TriangleAlert size={22} aria-hidden="true" />
        ) : (
          <Info size={22} aria-hidden="true" />
        )}
      </span>
      <div class="dk-tbody">
        <b>{item.title}</b>
        <small>{item.detail || item.subject}</small>
        {error && <p class="dk-err" role="alert">{error}</p>}
      </div>
      <div class="dk-tacts">
        {item.dismissible && (
          <button type="button" class="dk-btn" disabled={busy} onClick={() => void later()}>
            {busy ? "Saving…" : "Later"}
          </button>
        )}
        {gone ? (
          <button type="button" class="dk-btn primary" onClick={() => void removeMachine(gone).then((done) => done && goHome())}>
            Remove…
          </button>
        ) : (
          <button type="button" class="dk-btn primary" onClick={() => openTarget(item.target)}>
            Open
          </button>
        )}
      </div>
    </article>
  );
}
