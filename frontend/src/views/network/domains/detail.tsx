// One domain beside the list: what kind it is, in the same sentence as the list, and its jobs as parts.
import { useCallback, useEffect, useState } from "preact/hooks";
import { MoreHorizontal } from "lucide-preact";
import { read, saveText } from "../../../api";
import { ago } from "../../../format";
import { PageTabs } from "../../../page-head";
import { Empty, Skeleton } from "../../../ui";
import { PanelError, St } from "../../dash/bits";
import { type MenuAt, PopMenu } from "../../files/menu";
import { Confirm, errMessage, op } from "../common";
import { siteStatus, type OnlineSite } from "../online-data";
import "../vpn.css";
import { CertificateTab } from "./certificate";
import { describeChanges, internalState, zoneState, type CfZone, type CloudflareChangeResult, type HistoryEntry } from "./data";
import { KIND, domainHref, liesUnder, type Kind } from "./kinds";
import { NamesTab } from "./names";
import { RecordsTab } from "./records";
import { SettingsTab } from "./settings";
import type { useDomains } from "./use-domains";

function Changes({ zone }: { zone: string }) {
  const [rows, setRows] = useState<HistoryEntry[] | null>(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [busyId, setBusyId] = useState("");

  const load = useCallback(async () => {
    try {
      const r = await read<{ history: HistoryEntry[] }>("cloudflare.history", { zone });
      setRows(r.history);
    } catch (e) {
      setError(errMessage(e));
    }
  }, [zone]);
  useEffect(() => void load(), [load]);

  async function undo(row: HistoryEntry) {
    setBusyId(row.id);
    setError("");
    setNote("");
    try {
      await op<CloudflareChangeResult>("cloudflare.undo", { zone, change: row.id });
      await load();
      setNote("Undone.");
    } catch (e) {
      setError(errMessage(e));
    } finally {
      setBusyId("");
    }
  }

  return (
    <section class="pn dom-panel dom-history" aria-label="Changes">
      {error && <p class="error" role="alert">{error}</p>}
      {note && <p class="ok-note" role="status">{note}</p>}
      {!rows && !error && <Skeleton rows={3} label="Reading changes" />}
      {rows && !rows.length && <p class="muted">No changes made from OpsDesk yet. Each one shows here, ready to undo.</p>}
      {rows && rows.length > 0 && (
        <ul class="rows dom-hist" aria-label="Changes">
          {rows.map((row) => {
            const stateText = row.undone
              ? "Undone"
              : row.status === "unknown"
                ? "Not certain it was made"
                : row.status === "pending"
                  ? "In progress"
                  : row.status && row.status !== "ok"
                    ? row.status
                    : "";
            return (
              <li key={row.id}>
                <span class="two">
                  <strong>{describeChanges(row.changes, zone)}</strong>
                  <small title={row.at ? new Date(row.at * 1000).toLocaleString() : ""}>
                    {row.at ? ago(row.at) : "unknown time"}
                    {row.undo_of ? " · undo" : ""}
                  </small>
                </span>
                {stateText && <span class={`s ${!row.undone && row.status === "unknown" ? "warn-text" : ""}`}>{stateText}</span>}
                {row.status === "ok" && !row.undone && (
                  <Confirm
                    label={busyId === row.id ? "Working…" : "Undo"}
                    title="Undo this change?"
                    confirmLabel="Undo"
                    secondary
                    busy={busyId === row.id}
                    onConfirm={() => undo(row)}
                  >
                    The records go back to how they were before this change.
                  </Confirm>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

function SitesUsing({ sites, error, retry }: { sites: OnlineSite[]; error: string; retry: () => void }) {
  return (
    <section class="pn dom-panel" aria-label="Sites online on this domain">
      {error ? (
        <PanelError what="Online" message={error} retry={retry} />
      ) : (
        <ul class="rows">
          {sites.map((s) => {
            const st = siteStatus(s);
            return (
              <li key={s.id}>
                <a class="two" href="/app/network/domains/online">
                  <strong>{s.name}.{s.zone}</strong>
                  <small>{s.app || `Port ${s.port}`} on {s.host}</small>
                </a>
                <St tone={st.tone}>{st.label}</St>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

export function DomainDetail({ name, kind, part, data, sites, sitesError, retrySites, enabled, ready }: {
  name: string;
  kind: Kind;
  part: string;
  data: ReturnType<typeof useDomains>;
  sites: OnlineSite[];
  sitesError: string;
  retrySites: () => void;
  enabled: boolean;
  ready: boolean;
}) {
  const [menu, setMenu] = useState<MenuAt | null>(null);
  const [exportNote, setExportNote] = useState("");
  const [exportError, setExportError] = useState("");
  const zones = data.zones ?? [];
  const zone = zones.find((z) => z.name === name) ?? null;
  const domain = data.domains?.find((d) => d.zone === name) ?? null;

  if (kind === "private" ? !domain : !zone) {
    const failed = data.domainsError || data.zonesError;
    if (failed) return <p class="error" role="alert">{failed}</p>;
    if (!data.domains || !data.zones) return <Skeleton rows={5} label="Reading the domain" />;
    return (
      <Empty title={`No domain called ${name}`} action={<a class="btn" href="/app/network/domains">Back to Domains</a>}>
        It is not one of your private domains or one of your public ones at Cloudflare.
      </Empty>
    );
  }

  // A site belongs to the closest public domain above it.
  const mine = sites.filter((s) => s.zone === name || (s.zone.endsWith(`.${name}`) && !zones.some((z) => z.name === s.zone)));
  const parts: [string, string][] =
    kind === "private"
      ? [["names", "Names"], ["certificate", "Certificate"], ["settings", "Settings"]]
      : [
          ["records", "Records"],
          ...(zone!.can_edit !== false ? [["changes", "Changes"] as [string, string]] : []),
          ...(mine.length || sitesError ? [["online", "Online"] as [string, string]] : []),
        ];
  const active = parts.find(([k]) => k === part)?.[0] ?? parts[0][0];
  const state = kind === "private" ? internalState(enabled, ready) : zoneState(zone!);
  const under = kind === "private" ? liesUnder(name, zones.map((z) => z.name)) : "";
  const both = kind === "private" ? !!zone : !!domain;

  async function exportZone() {
    setExportError("");
    setExportNote("");
    try {
      const r = await read<{ zone: CfZone; text: string }>("cloudflare.export", { zone: name });
      saveText(`${name}.zone`, r.text, "text/plain");
      setExportNote("Zone file downloaded.");
    } catch (e) {
      setExportError(errMessage(e));
    }
  }

  return (
    <>
      <div class="dom-head">
        <h2 class="ph-section">{name}</h2>
        <St tone={state.tone}>{state.label}</St>
        {kind === "public" && (
          <button
            type="button"
            class="bt dom-more"
            aria-label={`Actions for ${name}`}
            onClick={(e) => {
              const r = e.currentTarget.getBoundingClientRect();
              setMenu({ x: r.right - 220, y: r.bottom + 4, title: name, items: [{ label: "Download as a zone file", run: () => void exportZone() }] });
            }}
          >
            <MoreHorizontal size={18} aria-hidden="true" />
          </button>
        )}
      </div>
      <p class="dom-says">
        <strong>{KIND[kind].title}.</strong> {KIND[kind].says}
        {under && <> It lies under <a href={domainHref(under, "records")}>{under}</a>.</>}
        {both && (
          <>
            {" "}
            <a href={domainHref(name, kind === "private" ? "records" : "names")}>
              {kind === "private" ? "This name is public too: see its records" : "This name is private too: see its names"}
            </a>
          </>
        )}
      </p>
      {exportError && <p class="error" role="alert">{exportError}</p>}
      {exportNote && <p class="ok-note" role="status">{exportNote}</p>}
      {parts.length > 1 && (
        <PageTabs label={`Parts of ${name}`} tabs={parts.map(([k, label]) => ({ label, href: domainHref(name, k), on: active === k }))} />
      )}
      {active === "records" && <RecordsTab zone={zone!} onCount={data.counted} />}
      {active === "changes" && <Changes zone={name} />}
      {active === "online" && <SitesUsing sites={mine} error={sitesError} retry={retrySites} />}
      {active === "names" && <NamesTab domain={domain!} enabled={enabled} />}
      {active === "certificate" && <CertificateTab domain={domain!} onReload={data.loadDomains} />}
      {active === "settings" && <SettingsTab domain={domain!} enabled={enabled} onReload={data.loadDomains} />}
      {menu && <PopMenu at={menu} onClose={() => setMenu(null)} />}
    </>
  );
}
