// Ways into this server: the ongoing access watch on one server's security page.
import { useEffect, useRef, useState } from "preact/hooks";
import { read } from "../../api";
import { ago } from "../../format";
import { Skeleton } from "../../ui";
import { Explain } from "../ask/explain";
import { St } from "../dash/bits";
import { errMessage, op } from "../network/common";
import { useVisibleEffect } from "./data";

type AccessItem = {
  group: string;
  id: string;
  label: string;
  detail: string;
  risk: "provider" | "check" | "info";
  volatile?: boolean;
  first?: boolean;
  new?: boolean;
  accepted?: boolean;
};
type AccessChange = {
  time: number;
  action: "added" | "removed";
  item: AccessItem;
};
type AccessResult = {
  host_id: string;
  name: string;
  items: Record<string, AccessItem[]>;
  changes: AccessChange[];
  first_at: number;
  seen_at: number;
  accepted: string[];
  unknown: string[];
  never_checked: boolean;
  proxmox_host?: string;
};

const GROUP_LABELS: Record<string, string> = {
  provider: "Host tools and guest agents",
  console: "Screen and boot options",
  keys: "Sign-in keys",
  accounts: "Accounts",
  services: "Start-up services",
  jobs: "Scheduled jobs and hooks",
  modules: "Kernel modules",
  sources: "Software sources",
  network: "Open ports and network",
  files: "Programs and changed files",
};

const PROVIDER_SENTENCE =
  "The hosting provider runs the machine this server is on, so it can always read its disk and memory or take a snapshot, and nothing inside the server can detect that.";

function providerSentence(proxmoxHost?: string): string {
  if (proxmoxHost) {
    return `Whoever has access to your Proxmox ${proxmoxHost} can always read this server's disk and memory or take a snapshot, and nothing inside the server can detect that.`;
  }
  return PROVIDER_SENTENCE;
}

function groupLabel(group: string): string {
  return GROUP_LABELS[group] || group.replace(/_/g, " ");
}

function allItems(r: AccessResult): AccessItem[] {
  return Object.values(r.items || {}).flat();
}

export function AccessPanel({ hostId, onChanged }: { hostId: string; onChanged?: () => void }) {
  const [data, setData] = useState<AccessResult | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState<"all" | string>("");
  const [actionError, setActionError] = useState("");
  const seq = useRef(0);

  async function load() {
    const n = ++seq.current;
    try {
      const r = await read<AccessResult>("security.access", { host_id: hostId });
      if (n !== seq.current) return;
      setData(r);
      setError("");
    } catch (e) {
      if (n === seq.current) setError(errMessage(e));
    }
  }

  useEffect(() => {
    setData(null);
    setError("");
    setActionError("");
    void load();
  }, [hostId]);

  useVisibleEffect(() => load());

  async function accept(ids: string[], all = false) {
    setBusy(all ? "all" : ids[0] || "one");
    setActionError("");
    try {
      const r = await op<AccessResult>("security.access_accept", all ? { host_id: hostId, all: true } : { host_id: hostId, ids });
      setData(r);
      onChanged?.();
    } catch (e) {
      setActionError(errMessage(e));
    } finally {
      setBusy("");
    }
  }

  if (!data && !error) return <Skeleton rows={3} label="Reading ways into this server" />;
  if (!data) {
    return (
      <div class="btn-row">
        <p class="error" role="alert">{error}</p>
        <button type="button" class="btn secondary" onClick={() => void load()}>Try again</button>
      </div>
    );
  }

  const groups = Object.entries(data.items || {}).sort(([a], [b]) => groupLabel(a).localeCompare(groupLabel(b)));
  const items = allItems(data);
  const newItems = items.filter((it) => it.new && !it.accepted);
  const worth = items.filter((it) => it.first && (it.risk === "provider" || it.risk === "check"));
  const changes = [...(data.changes || [])].reverse();

  return (
    <div class="sec-cs">
      <p class="s sec-note">{providerSentence(data.proxmox_host)}</p>
      {error && <p class="error" role="alert">{error}</p>}
      {actionError && <p class="error" role="alert">{actionError}</p>}
      {data.unknown.length > 0 && (
        <p class="warn-line" role="status">
          Could not read: {data.unknown.map(groupLabel).join(", ")}. Those parts were skipped, so nothing in them counts as gone.
        </p>
      )}
      {newItems.length > 0 && (
        <div class="btn-row">
          <button type="button" class="btn" disabled={!!busy} onClick={() => void accept([], true)}>
            {busy === "all" ? "Saving…" : "All of these are mine"}
          </button>
          <span class="s">{newItems.length} new {newItems.length === 1 ? "way" : "ways"} to look at</span>
        </div>
      )}
      {newItems.length > 0 && <Explain kind="access_new" subject={hostId} label="Is this normal?" area="security" />}
      {worth.length > 0 && (
        <details class="mt sec-details">
          <summary>Worth a look once: what was there at the first check ({worth.length})</summary>
          <ul class="rows sec-checks">
            {worth.map((it) => (
              <li key={`first:${it.id}`} class="sec-check-row needs">
                <span class="two">
                  <strong>{it.label}</strong>
                  <small>{it.detail}</small>
                </span>
              </li>
            ))}
          </ul>
        </details>
      )}
      {groups.length === 0 ? (
        <p class="s sec-note">
          {data.never_checked ? "This server has not been checked yet." : "No ways into this server were found."}
        </p>
      ) : (
        groups.map(([group, rows]) => (
          <details
            key={group}
            class="mt sec-details"
            open={rows.some((it) => it.new && !it.accepted)}
          >
            <summary>
              {groupLabel(group)} ({rows.length})
            </summary>
            <ul class="rows sec-checks">
              {rows.map((it) => (
                <li key={it.id} class="sec-check-row needs">
                  <span class="two">
                    <strong>
                      {it.label} {it.new && !it.accepted && <St tone="warn">New</St>}
                    </strong>
                    <small>{it.detail}</small>
                  </span>
                  {it.new && !it.accepted && (
                    <button
                      type="button"
                      class="bt"
                      disabled={!!busy}
                      onClick={() => void accept([it.id])}
                    >
                      {busy === it.id ? "Saving…" : "This is mine"}
                    </button>
                  )}
                </li>
              ))}
            </ul>
          </details>
        ))
      )}
      <h3>Changes</h3>
      {changes.length === 0 ? (
        <p class="s sec-note">Nothing has changed since the first check.</p>
      ) : (
        <ul class="rows sec-checks" aria-label="Changes to ways into this server">
          {changes.map((c, i) => (
            <li key={`${c.time}:${c.item.id}:${c.action}:${i}`} class="sec-check-row needs">
              <span class="two">
                <strong>
                  {c.action === "added" ? "Added" : "Removed"}: {c.item.label || c.item.id}
                </strong>
                <small>
                  {c.time ? ago(c.time) : "—"} · {c.item.detail}
                </small>
              </span>
            </li>
          ))}
        </ul>
      )}
      <p class="s sec-note">
        {data.seen_at ? `First check ${ago(data.first_at)}, last check ${ago(data.seen_at)}.` : "Not checked yet."}
      </p>
    </div>
  );
}
