// Ways into a server: the ongoing access watch on one server's security page.
import { useEffect, useRef, useState } from "preact/hooks";
import { call, read } from "../../../src/api";
import { ago } from "../../../src/format";
import { errText } from "../../pieces";
import { useVisibleEffect } from "../../../src/views/security/data";
import { Explain } from "./explain";
import { ErrorLine, Loading, StateTag, rowKeys, useMenu } from "./ui";
import { copyText } from "../../../src/crash";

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
type AccessChange = { time: number; action: "added" | "removed"; item: AccessItem };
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

export function AccessPanel({ hostId, onChanged }: { hostId: string; onChanged?: () => void }) {
  const [data, setData] = useState<AccessResult | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState<"all" | string>("");
  const [actionError, setActionError] = useState("");
  const seq = useRef(0);
  const menu = useMenu();

  async function load() {
    const n = ++seq.current;
    try {
      const r = await read<AccessResult>("security.access", { host_id: hostId });
      if (n !== seq.current) return;
      setData(r);
      setError("");
    } catch (e) {
      if (n === seq.current) setError(errText(e));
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
      const r = await call<AccessResult>(
        "security.access_accept",
        all ? { host_id: hostId, all: true } : { host_id: hostId, ids },
      );
      setData(r);
      onChanged?.();
    } catch (e) {
      setActionError(errText(e));
    } finally {
      setBusy("");
    }
  }

  if (!data && !error) return <Loading />;
  if (!data) {
    return <ErrorLine text={error} retry={() => void load()} />;
  }

  const groups = Object.entries(data.items || {}).sort(([a], [b]) => groupLabel(a).localeCompare(groupLabel(b)));
  const items = Object.values(data.items || {}).flat();
  const newItems = items.filter((it) => it.new && !it.accepted);
  const worth = items.filter((it) => it.first && (it.risk === "provider" || it.risk === "check"));
  const changes = [...(data.changes || [])].reverse();

  return (
    <div class="se-cs">
      <p class="se-note">{providerSentence(data.proxmox_host)}</p>
      {error && <p class="se-errline" role="alert">{error}</p>}
      {actionError && <p class="se-errline" role="alert">{actionError}</p>}
      {data.unknown.length > 0 && (
        <p class="se-warn" role="status">
          Could not read: {data.unknown.map(groupLabel).join(", ")}. Those parts were skipped, so nothing in them counts
          as gone.
        </p>
      )}
      {newItems.length > 0 && (
        <div class="se-inline">
          <button type="button" class="dk-btn primary" disabled={!!busy} onClick={() => void accept([], true)}>
            {busy === "all" ? "Saving…" : "All of these are mine"}
          </button>
          <span class="se-note">
            {newItems.length} new {newItems.length === 1 ? "way" : "ways"} to look at
          </span>
        </div>
      )}
      {newItems.length > 0 && <Explain kind="access_new" subject={hostId} label="Is this normal?" area="security" />}
      {worth.length > 0 && (
        <details class="se-details">
          <summary>Worth a look once: what was there at the first check ({worth.length})</summary>
          <div class="se-rows" data-se-rows>
            {worth.map((it) => (
              <div key={`first:${it.id}`} class="se-row" data-se-row tabIndex={0} onKeyDown={(e) => rowKeys(e)}>
                <div class="se-rowmain">
                  <strong>{it.label}</strong>
                  <small class="se-detail">{it.detail}</small>
                </div>
              </div>
            ))}
          </div>
        </details>
      )}
      {groups.length === 0 ? (
        <p class="se-empty">
          {data.never_checked ? "This server has not been checked yet." : "No ways into this server were found."}
        </p>
      ) : (
        groups.map(([group, rows]) => (
          <details key={group} class="se-details" open={rows.some((it) => it.new && !it.accepted)}>
            <summary>
              {groupLabel(group)} ({rows.length})
            </summary>
            <div class="se-rows" data-se-rows role="list" aria-label={groupLabel(group)}>
              {rows.map((it) => (
                <div
                  key={it.id}
                  class="se-row se-rowtop"
                  data-se-row
                  role="listitem"
                  tabIndex={0}
                  onKeyDown={(e) => rowKeys(e, it.new && !it.accepted ? { open: () => void accept([it.id]) } : {})}
                  onContextMenu={(e) =>
                    menu.open(
                      e,
                      [
                        ...(it.new && !it.accepted
                          ? [{ label: "This is mine", run: () => void accept([it.id]) }]
                          : []),
                        { label: "Copy detail", run: () => void copyText(it.detail) },
                      ],
                      it.label,
                    )
                  }
                >
                  <div class="se-rowmain">
                    <strong class="se-name">
                      {it.label}
                      {it.new && !it.accepted && <span class="se-inlinetag"><StateTag tone="warn">New</StateTag></span>}
                    </strong>
                    <small class="se-detail">{it.detail}</small>
                  </div>
                  <div class="se-rowacts">
                    <button type="button" class="dk-btn touch-only" onClick={() => void copyText(it.detail)}>
                      Copy detail
                    </button>
                    {it.new && !it.accepted && (
                      <button
                        type="button"
                        class="dk-btn"
                        disabled={!!busy}
                        onClick={() => void accept([it.id])}
                      >
                        {busy === it.id ? "Saving…" : "This is mine"}
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </details>
        ))
      )}
      <h3 class="se-h3">Changes</h3>
      {changes.length === 0 ? (
        <p class="se-empty">Nothing has changed since the first check.</p>
      ) : (
        <div class="se-rows" data-se-rows role="list" aria-label="Changes to ways into this server">
          {changes.map((c, i) => (
            <div
              key={`${c.time}:${c.item.id}:${c.action}:${i}`}
              class="se-row"
              data-se-row
              role="listitem"
              tabIndex={0}
              onKeyDown={(e) => rowKeys(e)}
            >
              <div class="se-rowmain">
                <strong>
                  {c.action === "added" ? "Added" : "Removed"}: {c.item.label || c.item.id}
                </strong>
                <small class="se-detail">
                  {c.time ? ago(c.time) : "—"} · {c.item.detail}
                </small>
              </div>
            </div>
          ))}
        </div>
      )}
      <p class="se-note">
        {data.seen_at ? `First check ${ago(data.first_at)}, last check ${ago(data.seen_at)}.` : "Not checked yet."}
      </p>
      {menu.node}
    </div>
  );
}
