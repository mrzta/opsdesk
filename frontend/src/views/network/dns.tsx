// One page for every DNS setting (it used to be spread over six places), rendered from the network record.
import { useEffect, useState } from "preact/hooks";
import { ago } from "../../format";
import { read } from "../../api";
import { useNetwork, useTick } from "../../store";
import type { NetDns } from "../../types";
import { Confirm, errMessage, op, Pill, Status, useAction } from "./common";
import { VpnHead } from "./vpn-head";
import { Skeleton } from "../../ui";
import { DnsTest } from "../services/dns-test";
import "../services/apps.css";

const lines = (s: string) => s.split(/[\s,]+/).filter(Boolean);

function Blocking({ d }: { d: NetDns }) {
  const b = d.blocking;
  const act = useAction();
  const [on, setOn] = useState(b.enabled);
  const [nightly, setNightly] = useState(b.nightly);
  const [lists, setLists] = useState(b.lists.join("\n"));
  const [allow, setAllow] = useState(b.allow.join("\n"));
  // New values from the server fill the fields. The section stays, so its "Saved." does too.
  useEffect(() => setOn(b.enabled), [b.enabled]);
  useEffect(() => setNightly(b.nightly), [b.nightly]);
  useEffect(() => setLists(b.lists.join("\n")), [b.lists.join()]);
  useEffect(() => setAllow(b.allow.join("\n")), [b.allow.join()]);
  const paused = b.paused_until > 0;
  return (
    <section aria-labelledby="dns-blocking">
      <h2 class="ph-section" id="dns-blocking">Ad blocking</h2>
      <p class="muted">
        {b.queries_today.toLocaleString()} queries today, {b.blocked_today.toLocaleString()} blocked ({b.blocked_pct_today}%).{" "}
        {b.domains_blocked > 0 && `${b.domains_blocked.toLocaleString()} domains on the lists${b.lists_updated > 0 ? `, updated ${ago(b.lists_updated)}` : ""}.`}
      </p>
      {b.lists_error && <p class="error" role="alert">{b.lists_error}</p>}
      {paused && <p class="muted">Paused; back on {ago(b.paused_until)}.</p>}
      <form
        class="net-form"
        onSubmit={(e) => {
          e.preventDefault();
          void act.run(() => op("dns.server_save", { part: "blocking", blocking: on, nightly, lists: lines(lists) }));
        }}
      >
        <div class="vpn-switch">
          <label class="check">
            <input type="checkbox" checked={on} onChange={(e) => setOn(e.currentTarget.checked)} />
            <span>Block ads, trackers and malware</span>
          </label>
          <span class="btn-row">
            {paused ? (
              <button type="button" class="btn secondary" disabled={act.busy} onClick={() => void act.run(() => op("dns.pause", { choice: "resume" }), () => "Blocking is back on.")}>
                Resume blocking
              </button>
            ) : (
              [["5", "Pause 5 min"], ["60", "Pause 1 hour"], ["tomorrow", "Pause until tomorrow"]].map(([c, l]) => (
                <button key={c} type="button" class="btn secondary" disabled={act.busy || !b.enabled} onClick={() => void act.run(() => op("dns.pause", { choice: c }), () => "Blocking paused.")}>
                  {l}
                </button>
              ))
            )}
          </span>
        </div>
        <div class="vpn-switch">
          <label class="check">
            <input type="checkbox" checked={nightly} onChange={(e) => setNightly(e.currentTarget.checked)} />
            <span>Update the lists every night</span>
          </label>
          <button type="button" class="btn secondary" disabled={act.busy} onClick={() => void act.run(() => op("dns.lists_update"), () => "Lists updated.")}>
            Update lists now
          </button>
        </div>
        <label class="field">
          <span>Block lists (one address per line)</span>
          <textarea id="dns-lists" value={lists} onInput={(e) => setLists(e.currentTarget.value)} />
          <span class="sub">Ready-made: {b.presets.map((p) => p.label.split(" (")[0]).join(", ")}.</span>
        </label>
        <div class="btn-row">
          <button class="btn" type="submit" disabled={act.busy}>Save blocking</button>
        </div>
      </form>
      <form
        class="net-form"
        onSubmit={(e) => {
          e.preventDefault();
          void act.run(() => op("dns.server_save", { part: "allow", allow: lines(allow) }));
        }}
      >
        <label class="field">
          <span>Always allow these sites (one per line)</span>
          <textarea id="dns-allow" value={allow} onInput={(e) => setAllow(e.currentTarget.value)} />
        </label>
        <div class="btn-row">
          <button class="btn" type="submit" disabled={act.busy}>Save allow list</button>
        </div>
      </form>
      <Status error={act.error} note={act.note} />
    </section>
  );
}

function Lookup() {
  const [name, setName] = useState("");
  const [out, setOut] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const act = useAction();
  const [blockedName, setBlockedName] = useState("");
  return (
    <section aria-labelledby="dns-lookup">
      <h2 class="ph-section" id="dns-lookup">Is a site blocked?</h2>
      <form
        class="net-form"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setErr("");
          setOut("");
          setBlockedName("");
          try {
            const r = await read<{ name: string; blocked: boolean; matched: string; allowed_by: string; answer_detail: string }>("dns.lookup", { name });
            const allow = r.allowed_by ? ` (allowed by ${r.allowed_by})` : "";
            setOut(r.blocked ? `${r.name} is blocked (${r.matched}).` : `${r.name} is not blocked${allow}. ${r.answer_detail || ""}`.trim());
            if (r.blocked) setBlockedName(r.name);
          } catch (x) {
            setErr(errMessage(x));
          } finally {
            setBusy(false);
          }
        }}
      >
        <label class="field">
          <span>Site name</span>
          <input id="dns-lookup-name" value={name} onInput={(e) => setName(e.currentTarget.value)} placeholder="example.com" />
        </label>
        <div class="btn-row">
          <button class="btn secondary" type="submit" disabled={busy || !name.trim()}>Check</button>
          {blockedName && (
            <button type="button" class="btn secondary" disabled={act.busy} onClick={() => void act.run(() => op("dns.allow_site", { name: blockedName }), () => `${blockedName} is now allowed.`)}>
              Allow it
            </button>
          )}
        </div>
      </form>
      {err && <p class="error" role="alert">{err}</p>}
      {out && <p role="status">{out}</p>}
      <Status error={act.error} note={act.note} />
    </section>
  );
}

function Upstreams({ d }: { d: NetDns }) {
  const act = useAction();
  const [ups, setUps] = useState(d.upstreams.join(", "));
  useEffect(() => setUps(d.upstreams.join(", ")), [d.upstreams.join()]);
  return (
    <section aria-labelledby="dns-up">
      <h2 class="ph-section" id="dns-up">Upstream servers</h2>
      <p class="muted">Where the server asks when a name isn't blocked or internal.</p>
      <form
        class="net-form"
        onSubmit={(e) => {
          e.preventDefault();
          void act.run(() => op("dns.server_save", { part: "upstreams", upstreams: lines(ups) }));
        }}
      >
        <label class="field">
          <span>Servers (addresses, separated by commas)</span>
          <input id="dns-upstreams" value={ups} onInput={(e) => setUps(e.currentTarget.value)} />
        </label>
        <div class="btn-row">
          <button class="btn" type="submit" disabled={act.busy}>Save</button>
        </div>
      </form>
      <Status error={act.error} note={act.note} />
    </section>
  );
}

function Internal({ d }: { d: NetDns }) {
  const z = d.internal;
  const zone = z.zone || z.zones[0] || "";
  const href = zone ? `/app/network/domains/${encodeURIComponent(zone)}/names` : "/app/network/domains";
  return (
    <section id="dns-internal" aria-labelledby="dns-internal-h">
      <div class="section-head">
        <h2 class="ph-section" id="dns-internal-h">Private names</h2>
        <a href={href}>Private names and domains →</a>
      </div>
      <p class="muted">Only devices on your VPN can open these names, such as nas.int.example.com.</p>
      {z.enabled ? (
        <p>
          {z.zones.length > 0 && `${z.zones.length === 1 ? "Domain" : "Domains"} ${z.zones.join(", ")}. `}
          {z.records.length} {z.records.length === 1 ? "name" : "names"}. <a href={href}>Manage private names</a>
        </p>
      ) : (
        <p>Private names are turned off. <a href="/app/network/domains">Turn them on in Domains</a>.</p>
      )}
    </section>
  );
}

function Clients({ d }: { d: NetDns }) {
  const c = d.clients;
  const act = useAction();
  const [dns1, setDns1] = useState(c.dns[0] ?? "");
  const [dns2, setDns2] = useState(c.dns[1] ?? "");
  const [override, setOverride] = useState(false);
  useEffect(() => (setDns1(c.dns[0] ?? ""), setDns2(c.dns[1] ?? "")), [c.dns.join()]);
  const stale = c.full.filter((x) => x.needs_update).map((x) => x.name);
  return (
    <section aria-labelledby="dns-clients">
      <h2 class="ph-section" id="dns-clients">What VPN devices use</h2>
      <p class="muted">
        New devices are told to use {c.dns.join(", ") || "nothing set"}
        {c.uses_internal ? " (this server's DNS)" : ""}.
      </p>
      <form
        class="net-form"
        onSubmit={(e) => {
          e.preventDefault();
          void act.run(() => op("dns.save", { dns1, dns2, override }));
        }}
      >
        <label class="field">
          <span>First DNS server</span>
          <input id="dns-first" value={dns1} onInput={(e) => setDns1(e.currentTarget.value)} />
        </label>
        <label class="field">
          <span>Second DNS server (optional)</span>
          <input id="dns-second" value={dns2} onInput={(e) => setDns2(e.currentTarget.value)} />
        </label>
        <label class="check">
          <input type="checkbox" checked={override} onChange={(e) => setOverride(e.currentTarget.checked)} />
          <span>Save even if the test fails</span>
        </label>
        <div class="btn-row">
          <button class="btn" type="submit" disabled={act.busy}>Save</button>
          <button type="button" class="btn secondary" disabled={act.busy} onClick={() => void act.run(() => op("server.dns_apply"), () => "Done.")}>
            Use this server's DNS
          </button>
        </div>
      </form>
      {stale.length > 0 && (
        <div>
          <p>
            {stale.length} device{stale.length === 1 ? "" : "s"} {stale.length === 1 ? "still uses" : "still use"} other DNS: {stale.join(", ")}.
          </p>
          <Confirm
            label="Update their configs"
            title={`Rewrite the config of ${stale.length} device${stale.length === 1 ? "" : "s"}?`}
            confirmLabel="Rewrite"
            secondary
            busy={act.busy}
            onConfirm={async () => void (await act.run(() => op("dns.rewrite", { clients: stale }), () => "Configs updated. Devices pick them up when they next import the config."))}
          >
            Each device needs its new config; an old one keeps the old DNS.
          </Confirm>
        </div>
      )}
      <Status error={act.error} note={act.note} />
    </section>
  );
}

/** A detail from the server as its own sentence: a capital first, a full stop last. */
const sentence = (s: string) => (s ? `${s[0].toUpperCase()}${s.slice(1)}${/[.!?]$/.test(s) ? "" : "."}` : "");

export function DnsView() {
  const { network, error } = useNetwork();
  const [part, setPart] = useState("blocking");
  useTick(15);
  const d = network?.dns;
  const installed = !!d?.service.installed;
  const parts = [
    ...(installed ? [["blocking", "Ad blocking"], ["lookup", "Site check"]] : []),
    ["test", "DNS test"],
    ["upstreams", "Upstream servers"],
    ...(installed ? [["internal", "Private names"]] : []),
    ["clients", "VPN devices"],
  ];
  const active = parts.some(([key]) => key === part) ? part : parts[0][0];
  // A warning says what is wrong first; what the DNS test found follows.
  const says = d
    ? [...new Set((d.state.tone === "warn" ? [d.state.detail, d.service.detail] : [d.service.detail || d.state.detail]).map((s) => sentence(s || "")))]
        .filter(Boolean)
        .join(" ")
    : "";
  return (
    <div class="board vpn-page">
      <VpnHead on="DNS" />
      <div class="vpn-body">
        {error && <p class="error" role="alert">{error}</p>}
        {!d && !error && <Skeleton />}
        {d && (
          <div class="ph-split">
            <nav class="vpn-parts" aria-label="DNS settings">
              {parts.map(([key, label]) => (
                <button key={key} type="button" aria-current={active === key ? "page" : undefined} onClick={() => setPart(key)}>{label}</button>
              ))}
            </nav>
            <div class="ph-form">
              <p class="muted">
                This server's DNS: <Pill state={d.state} /> {says}
                {!d.resolver.via_local && ` The server itself asks ${d.resolver.nameservers.join(", ") || "?"}, not its own DNS.`}
              </p>
              {active === "blocking" && <Blocking d={d} />}
              {active === "lookup" && <Lookup />}
              {active === "test" && (
                <section aria-labelledby="dns-test">
                  <h2 class="ph-section" id="dns-test">DNS test</h2>
                  <DnsTest />
                </section>
              )}
              {active === "upstreams" && <Upstreams d={d} />}
              {active === "internal" && <Internal d={d} />}
              {active === "clients" && <Clients d={d} />}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
