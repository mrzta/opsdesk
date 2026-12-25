// Domains, the same on the website and in the Windows app: two groups in a list, Private and Public,
// and beside it the one that is picked. On a phone the list and the domain are two screens.
import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { ago } from "../../../format";
import { useNetwork, useTick } from "../../../store";
import { Skeleton } from "../../../ui";
import { VpnHead } from "../vpn-head";
import { openAdd } from "./add-window";
import { ownerZone } from "./data";
import { DomainDetail } from "./detail";
import { openKeysWindow } from "./keys";
import { KIND, clean, domainHref, kindOfPart, partName, privateRow, publicRow, type Kind, type Row } from "./kinds";
import { domainsChanged, useDomains, useSites } from "./use-domains";
import "./domains.css";

function Group({ kind, rows, chosen, loading, extra, note }: {
  kind: Kind;
  rows: Row[];
  chosen: string;
  loading: boolean;
  extra?: ComponentChildren;
  note?: ComponentChildren;
}) {
  return (
    <section class="dom-group" aria-label={`${KIND[kind].title} domains`}>
      <div class="dom-group-h">
        <h2 class="ph-section">{KIND[kind].title}</h2>
        {extra}
      </div>
      <p class="dom-says">{KIND[kind].says}</p>
      {note}
      {loading && <Skeleton rows={2} label="Reading your domains" />}
      {rows.length > 0 && (
        <ul class="dom-items">
          {rows.map((r) => (
            <li key={r.name}>
              <a href={domainHref(r.name, kind === "private" ? "names" : "records")} aria-current={chosen === `${kind}:${r.name}` ? "true" : undefined}>
                <strong>{r.name}</strong>
                <small class={r.tone === "warn" || r.tone === "bad" ? `is-${r.tone}` : ""}>{r.says}</small>
                {r.under && <small>under {r.under}</small>}
              </a>
            </li>
          ))}
        </ul>
      )}
      <button type="button" class="bt dom-make" onClick={() => void openAdd(kind)}>{KIND[kind].make}</button>
    </section>
  );
}

export function DomainsView({ name = "", tab = "" }: { name?: string; tab?: string }) {
  const data = useDomains();
  const { sites, error: sitesError, retry: retrySites } = useSites();
  const { network } = useNetwork();
  const [q, setQ] = useState("");
  const splitRef = useRef<HTMLDivElement>(null);
  useTick(30);
  const enabled = data.enabled || !!network?.dns.internal.enabled;
  const ready = network ? network.dns.internal.ready : true;
  const zones = [...(data.zones ?? [])].sort((a, b) => a.name.localeCompare(b.name));
  const publicNames = zones.map((z) => z.name);
  const owned = (data.domains ?? []).map((d) => d.zone);
  // Every name that answers, the ones OpsDesk makes for devices included.
  const names = (zone: string) => network && new Set(network.dns.internal.records.map((r) => r.domain).filter((n) => ownerZone(n, owned) === zone)).size;
  const privates = (data.domains ?? []).map((d) => privateRow(d, publicNames, enabled, ready, names(d.zone) ?? d.names));
  const publics = zones.map((z) => publicRow(z, data.counts[z.name], data.problems));

  const asked = clean(name);
  const shown = asked || privates[0]?.name || publics[0]?.name || "";
  const part = partName(tab);
  const hasPrivate = privates.some((r) => r.name === shown);
  const hasPublic = publicNames.includes(shown);
  // The part asked for says which kind; a name that is only one kind is that kind whatever was asked.
  const wanted = kindOfPart(part) || "private";
  const kind: Kind =
    wanted === "public" ? (hasPublic || !hasPrivate ? "public" : "private") : hasPrivate || !hasPublic ? "private" : "public";

  useEffect(() => {
    if (asked && matchMedia("(max-width: 760px)").matches) {
      splitRef.current?.closest(".dk-main")?.scrollTo(0, 0);
      scrollTo(0, 0);
    }
  }, [asked]);

  const term = q.trim().toLowerCase();
  const found = (rows: Row[]) => (term ? rows.filter((r) => `${r.name} ${r.says}`.toLowerCase().includes(term)) : rows);
  const chosen = shown ? `${kind}:${shown}` : "";
  const keys = () => void openKeysWindow({ onChanged: domainsChanged });

  return (
    <div class="board vpn-page">
      <VpnHead on="Domains" actions={<button type="button" class="btn" onClick={() => void openAdd()}>Add</button>} />
      <div ref={splitRef} class={`dom-split${asked ? " chosen" : ""}`}>
        <div class="dom-side">
          {privates.length + publics.length > 6 && (
            <input type="search" class="dom-search" placeholder="Search domains" aria-label="Search domains" value={q} onInput={(e) => setQ(e.currentTarget.value)} />
          )}
          <Group
            kind="private"
            rows={found(privates)}
            chosen={chosen}
            loading={!data.domains && !data.domainsError}
            note={data.domainsError && <p class="error" role="alert">{data.domainsError}</p>}
          />
          <Group
            kind="public"
            rows={found(publics)}
            chosen={chosen}
            loading={!data.zones && !data.zonesError}
            extra={
              <>
                <button type="button" class="btn-link dom-link" onClick={keys}>Cloudflare keys</button>
                {!!data.keys?.length && (
                  <button
                    type="button"
                    class="btn-link dom-link"
                    disabled={data.checking}
                    title={data.checkedAt ? `Checked ${ago(data.checkedAt)}` : undefined}
                    onClick={() => void data.reload(true)}
                  >
                    {data.checking ? "Checking…" : "Check again"}
                  </button>
                )}
              </>
            }
            note={
              <>
                {data.zonesError && <p class="error" role="alert">{data.zonesError}</p>}
                {data.problems.map((p, i) => (
                  <p key={`${p.key}-${i}`} class="dom-problem">
                    {data.keys?.find((k) => k.id === p.key)?.label || p.label || "A Cloudflare key"}: {p.message}{" "}
                    <button type="button" class="btn-link" onClick={keys}>Fix key</button>
                  </p>
                ))}
              </>
            }
          />
        </div>
        <div class="dom-detail">
          {asked && <a class="ph-back dom-back" href="/app/network/domains">All domains</a>}
          {shown && (
            <DomainDetail key={chosen} name={shown} kind={kind} part={part} data={data} sites={sites} sitesError={sitesError} retrySites={() => void retrySites()} enabled={enabled} ready={ready} />
          )}
        </div>
      </div>
    </div>
  );
}

export function DomainsRoute({ name, tab }: { name?: string; tab?: string }) {
  return <DomainsView name={name} tab={tab} />;
}
