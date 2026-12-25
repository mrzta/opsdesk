// The server's security check-up: what to fix, the ways into it, and what CrowdSec blocks.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../../src/api";
import { ago } from "../../../src/format";
import type { Device } from "../../../src/types";
import { useOverview, useVisibleEffect, type Finding } from "../../../src/views/security/data";
import { openPage } from "../../nav";
import { errText } from "../../pieces";
import { Blocked } from "../security/crowdsec";
import { FindingDetail } from "./finding";
import { Btn, Facts, op, Said, Split, useAct, type Item } from "./parts";

type Way = { group: string; id: string; label: string; detail: string; risk: string; first?: boolean; new?: boolean; accepted?: boolean };
type Access = {
  items: Record<string, Way[]>;
  changes: { time: number; action: "added" | "removed"; item: Way }[];
  first_at: number;
  seen_at: number;
  unknown: string[];
  never_checked: boolean;
  proxmox_host?: string;
};
const WAYS: Record<string, string> = {
  provider: "Host tools and guest agents", console: "Screen and boot options", keys: "Sign-in keys", accounts: "Accounts",
  services: "Start-up services", jobs: "Scheduled jobs and hooks", modules: "Kernel modules", sources: "Software sources",
  network: "Open ports and network", files: "Programs and changed files",
};
const wayName = (g: string) => WAYS[g] || g.replace(/_/g, " ");

export function Security({ device }: { device: Device }) {
  const hostId = device.host_id;
  const { data, error, reload } = useOverview();
  const [access, setAccess] = useState<Access | null>(null);
  const [accessError, setAccessError] = useState("");
  const entry = data?.servers.find((s) => s.host_id === hostId);
  const loadAccess = () => read<Access>("security.access", { host_id: hostId }).then((r) => (setAccess(r), setAccessError("")), (e) => setAccessError(errText(e)));
  useEffect(() => void loadAccess(), [hostId]);
  useVisibleEffect(loadAccess);
  const act = useAct(reload);

  if (!data) {
    return error ? (
      <>
        <p class="dk-err" role="alert">{error}</p>
        <div><Btn onClick={() => void reload()}>Try again</Btn></div>
      </>
    ) : (
      <p class="dk-muted" role="status">Reading the security check-up…</p>
    );
  }
  if (!entry) return <p class="dk-muted">This server is not in the security check-up. It may have been removed from management.</p>;

  const fullPage = `/updates/security/${encodeURIComponent(hostId)}`;
  const finding = (f: Finding, group: string): Item => {
    const ignore = {
      label: f.ignored ? "Count it again" : "Ignore",
      disabled: act.busy,
      run: () => void act.run(() => op(f.ignored ? "security.unignore" : "security.ignore", { host_id: hostId, finding: f.id }), f.ignored ? "Counted again." : "Ignored. You can bring it back."),
    };
    return {
      id: `f-${f.id}`,
      group,
      title: f.title,
      tone: f.ignored || f.tone === "unknown" ? "idle" : f.tone,
      menu: [ignore],
      del: f.ignored ? undefined : ignore,
      detail: () => <FindingDetail finding={f} hostId={hostId} reload={reload} ignore={ignore} />,
    };
  };
  const live = entry.findings.filter((f) => !f.ignored);
  const toFix = live.filter((f) => f.tone === "bad" || f.tone === "warn").sort((a, b) => Number(a.tone !== "bad") - Number(b.tone !== "bad"));

  const accept = (ids: string[] | null) =>
    void act.run(async () => setAccess(await op<Access>("security.access_accept", ids ? { host_id: hostId, ids } : { host_id: hostId, all: true })), "Saved.");
  const ways = Object.values(access?.items ?? {}).flat();
  const fresh = ways.filter((w) => w.new && !w.accepted);
  const worth = ways.filter((w) => w.first && (w.risk === "provider" || w.risk === "check"));
  const wayList = (rows: Way[]) => <Facts rows={rows.map((w) => [w.label, `${w.detail}${w.new && !w.accepted ? " (new)" : ""}`])} />;

  const items: Item[] = [
    ...toFix.map((f) => finding(f, "To fix")),
    ...fresh.map((w): Item => ({
      id: `n-${w.id}`,
      group: "New ways in",
      title: w.label,
      sub: wayName(w.group),
      tone: "warn",
      fix: { label: "This is mine", disabled: act.busy, run: () => accept([w.id]) },
      menu: [{ label: "All of these are mine", disabled: act.busy, run: () => accept(null) }],
      detail: () => (
        <>
          <p>{w.detail}</p>
          {fresh.length > 1 && <Btn disabled={act.busy} onClick={() => accept(null)}>All {fresh.length} of these are mine</Btn>}
          <button type="button" class="dk-link" onClick={() => openPage(fullPage)}>Is this normal? Ask on the full page</button>
        </>
      ),
    })),
    {
      id: "summary",
      group: "Server",
      title: "Check-up",
      sub: toFix.length ? `${toFix.length} to fix` : "Nothing to fix",
      tone: toFix.some((f) => f.tone === "bad") ? "bad" : toFix.length ? "warn" : "ok",
      detail: () => (
        <>
          {entry.error && <p class="mt-warn">{entry.error}</p>}
          <p>{entry.checked_at ? `Checked ${ago(entry.checked_at)}.` : "Not checked yet."}{entry.reachable ? "" : " The server could not be reached."}</p>
          <p class="dk-muted">Fixing with AI, explanations and the list of known software flaws (CVEs) are on the full page.</p>
          <Btn onClick={() => openPage(fullPage)}>Open the full page</Btn>
        </>
      ),
    },
    {
      id: "ways",
      group: "Server",
      title: "Ways into this server",
      sub: access ? String(ways.length) : "",
      tone: access?.unknown.length || accessError ? "warn" : undefined,
      detail: () => (
        <>
          <p class="dk-muted">
            {access?.proxmox_host ? `Whoever has access to your Proxmox ${access.proxmox_host}` : "The hosting provider"} can always read this server's disk and memory or take a snapshot, and nothing inside the server can detect that.
          </p>
          {accessError && <p class="dk-err" role="alert">{accessError} <button type="button" class="dk-link" onClick={() => void loadAccess()}>Try again</button></p>}
          {!access && !accessError && <p class="dk-muted" role="status">Loading…</p>}
          {!!access?.unknown.length && <p class="mt-warn">Could not read: {access.unknown.map(wayName).join(", ")}. Those parts were skipped, so nothing in them counts as gone.</p>}
          {access && !ways.length && <p>{access.never_checked ? "This server has not been checked yet." : "No ways into this server were found."}</p>}
          {!!worth.length && <details><summary>Worth a look once: what was there at the first check ({worth.length})</summary>{wayList(worth)}</details>}
          {Object.entries(access?.items ?? {}).sort(([a], [b]) => wayName(a).localeCompare(wayName(b))).map(([g, rows]) => (
            <details key={g}><summary>{wayName(g)} ({rows.length})</summary>{wayList(rows)}</details>
          ))}
          {access && <p class="dk-muted">{access.seen_at ? `First check ${ago(access.first_at)}, last check ${ago(access.seen_at)}.` : "Not checked yet."}</p>}
        </>
      ),
    },
    {
      id: "changes",
      group: "Server",
      title: "Changes to ways in",
      sub: access ? String(access.changes.length) : "",
      detail: () =>
        access?.changes.length ? (
          <Facts rows={[...access.changes].reverse().map((c) => [`${c.action === "added" ? "Added" : "Removed"} ${c.time ? ago(c.time) : ""}`, `${c.item.label || c.item.id}. ${c.item.detail}`])} />
        ) : (
          <p class="dk-muted">Nothing has changed since the first check.</p>
        ),
    },
    ...(entry.crowdsec
      ? [
          { id: "blocks", group: "CrowdSec", title: "Blocked addresses", sub: entry.crowdsec.own_bans != null ? String(entry.crowdsec.own_bans) : "", detail: () => <Blocked key={hostId} machines={[{ host_id: hostId, name: entry.name }]} single onChanged={() => void reload()} /> },
        ]
      : []),
    ...live.filter((f) => f.tone === "ok").map((f) => finding(f, "Good")),
    ...live.filter((f) => f.tone === "unknown").map((f) => finding(f, "Could not check")),
    ...entry.findings.filter((f) => f.ignored).map((f) => finding(f, "Ignored")),
  ];
  return (
    <>
      {error && <p class="dk-err" role="alert">{error}</p>}
      <Said act={act} />
      <Split label="Security" items={items} closed={["Good", "Could not check", "Ignored"]} />
    </>
  );
}
