import { useEffect, useState } from "preact/hooks";
import { call, read } from "../../../src/api";
import { ask } from "../../../src/modal";
import { loadNetwork, useNetwork, useTick } from "../../../src/store";
import type { NetDns } from "../../../src/types";
import { failText } from "../../../src/crash";
import { DnsTest } from "../apps/tools";
import { VpnHead } from "../../../src/views/network/vpn-head";
import "../apps/ap.css";

const errText = failText;

const lines = (s: string) => s.split(/[\s,]+/).filter(Boolean);

export function DnsScreen() {
  const { network, error } = useNetwork();
  const [section, setSection] = useState("blocking");
  const d = network?.dns;
  useTick(15);
  useEffect(() => void loadNetwork(), []);
  const sections = [
    ...(d?.service.installed ? [["blocking", "Ad blocking"], ["lookup", "Site check"]] : []),
    ["test", "DNS test"],
    ["upstreams", "Upstream servers"],
    ["clients", "VPN devices"],
  ];
  const active = sections.some(([key]) => key === section) ? section : sections[0][0];
  return (
    <div class="vpn-page">
      <VpnHead on="DNS" />
      <div class="vpn-body">
      {error && <p class="dm-error" role="alert">{error}</p>}
      {!d && !error && <p class="dm-muted" role="status">Loading DNS settings…</p>}
      {d && (
        <div class="ph-split">
          <nav class="dm-list" aria-label="DNS settings">
            {sections.map(([key, label]) => (
              <button type="button" class={active === key ? "dm-row dm-selected" : "dm-row"} aria-current={active === key ? "page" : undefined} onClick={() => setSection(key)}>{label}</button>
            ))}
          </nav>
          <main class="dm-detail ph-form">
            <p class="dm-muted">This server's DNS: <span class={`dm-state ${d.state.tone}`}>{d.state.label}</span>{d.state.tone === "warn" && ` ${d.state.detail}`}</p>
            {active === "blocking" && <Blocking d={d} />}
            {active === "lookup" && <Lookup />}
            {active === "test" && <section class="dm-section"><h2 class="ph-section">DNS test</h2><DnsTest /></section>}
            {active === "upstreams" && <Upstreams d={d} />}
            {active === "clients" && <Clients d={d} />}
          </main>
        </div>
      )}
      </div>
    </div>
  );
}

function Blocking({ d }: { d: NetDns }) {
  const b = d.blocking;
  const [on, setOn] = useState(b.enabled);
  const [nightly, setNightly] = useState(b.nightly);
  const [lists, setLists] = useState(b.lists.join("\n"));
  const [allow, setAllow] = useState(b.allow.join("\n"));
  useEffect(() => setOn(b.enabled), [b.enabled]);
  useEffect(() => setNightly(b.nightly), [b.nightly]);
  useEffect(() => setLists(b.lists.join("\n")), [b.lists.join()]);
  useEffect(() => setAllow(b.allow.join("\n")), [b.allow.join()]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  async function run(fn: () => Promise<unknown>, done: string) {
    setBusy(true); setError(""); setNote("");
    try { await fn(); await loadNetwork(); setNote(done); } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  return (
    <section class="dm-section">
      <h2 class="ph-section">Ad blocking</h2>
      <p class="dm-muted">{b.queries_today.toLocaleString()} queries today, {b.blocked_today.toLocaleString()} blocked ({b.blocked_pct_today}%).</p>
      {b.lists_error && <p class="dm-error" role="alert">{b.lists_error}</p>}
      {error && <p class="dm-error" role="alert">{error}</p>}
      {note && <p class="dm-ok" role="status">{note}</p>}
      <div class="vpn-switch">
        <label class="dm-check"><input type="checkbox" checked={on} onChange={(e) => setOn(e.currentTarget.checked)} /> Block ads, trackers and malware</label>
        <div class="dm-actions">
          {b.paused_until > 0
            ? <button type="button" disabled={busy} onClick={() => void run(() => call("dns.pause", { choice: "resume" }), "Blocking is back on.")}>Resume</button>
            : <>
              <button type="button" disabled={busy || !on} onClick={() => void run(() => call("dns.pause", { choice: "5" }), "Blocking paused.")}>Pause 5 min</button>
              <button type="button" disabled={busy || !on} onClick={() => void run(() => call("dns.pause", { choice: "60" }), "Blocking paused.")}>Pause 1 hour</button>
            </>}
        </div>
      </div>
      <div class="vpn-switch">
        <label class="dm-check"><input type="checkbox" checked={nightly} onChange={(e) => setNightly(e.currentTarget.checked)} /> Update block lists every night</label>
        <div class="dm-actions"><button type="button" disabled={busy} onClick={() => void run(() => call("dns.lists_update"), "Lists updated.")}>Update lists</button></div>
      </div>
      <label class="dm-field"><span>Block lists</span><textarea rows={5} value={lists} onInput={(e) => setLists(e.currentTarget.value)} /></label>
      <div class="dm-actions"><button type="button" disabled={busy} onClick={() => void run(() => call("dns.server_save", { part: "blocking", blocking: on, nightly, lists: lines(lists) }), "Blocking settings saved.")}>Save blocking</button></div>
      <label class="dm-field"><span>Always allow</span><textarea rows={4} value={allow} onInput={(e) => setAllow(e.currentTarget.value)} /></label>
      <div class="dm-actions"><button type="button" disabled={busy} onClick={() => void run(() => call("dns.server_save", { part: "allow", allow: lines(allow) }), "Allow list saved.")}>Save allow list</button></div>
    </section>
  );
}

async function confirmRewrite(names: string[], action: () => void | Promise<void>) {
  const yes = await ask<boolean>(`Rewrite ${names.length} device config${names.length === 1 ? "" : "s"}?`, (close) => (
    <div class="dm-confirm">
      <p>Each device needs to import the new DNS settings. Old configs keep the old DNS.</p>
      <div class="dm-actions"><button type="button" onClick={() => close(true)}>Rewrite</button><button type="button" onClick={() => close(false)}>Cancel</button></div>
    </div>
  ));
  if (yes) await action();
}

function Lookup() {
  const [name, setName] = useState("");
  const [out, setOut] = useState("");
  const [blocked, setBlocked] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  return (
    <section class="dm-section">
      <h2 class="ph-section">Is a site blocked?</h2>
      <form class="dm-actions" onSubmit={async (e) => {
        e.preventDefault(); setBusy(true); setError(""); setOut(""); setBlocked("");
        try {
          const r = await read<{ name: string; blocked: boolean; matched: string; allowed_by: string; answer_detail: string }>("dns.lookup", { name });
          const allow = r.allowed_by ? ` (allowed by ${r.allowed_by})` : "";
          setOut(r.blocked ? `${r.name} is blocked (${r.matched}).` : `${r.name} is not blocked${allow}. ${r.answer_detail || ""}`.trim());
          if (r.blocked) setBlocked(r.name);
        } catch (e) { setError(errText(e)); } finally { setBusy(false); }
      }}>
        <label class="dm-field"><span>Site name</span><input value={name} placeholder="example.com" onInput={(e) => setName(e.currentTarget.value)} /></label>
        <button type="submit" disabled={busy || !name.trim()}>{busy ? "Checking…" : "Check"}</button>
        {blocked && <button type="button" disabled={busy} onClick={async () => {
          setBusy(true); setError("");
          try { await call("dns.allow_site", { name: blocked }); setOut(`${blocked} is now allowed.`); setBlocked(""); await loadNetwork(); }
          catch (e) { setError(errText(e)); } finally { setBusy(false); }
        }}>Allow it</button>}
      </form>
      {error && <p class="dm-error" role="alert">{error}</p>}
      {out && <p role="status">{out}</p>}
    </section>
  );
}

function Upstreams({ d }: { d: NetDns }) {
  const [value, setValue] = useState(d.upstreams.join(", "));
  useEffect(() => setValue(d.upstreams.join(", ")), [d.upstreams.join()]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  return (
    <section class="dm-section">
      <h2 class="ph-section">Upstream servers</h2>
      <p class="dm-muted">Where the server asks for names that are not blocked or private.</p>
      {error && <p class="dm-error" role="alert">{error}</p>}
      {note && <p class="dm-ok" role="status">{note}</p>}
      <form class="dm-actions" onSubmit={async (e) => {
        e.preventDefault(); setBusy(true); setError(""); setNote("");
        try { await call("dns.server_save", { part: "upstreams", upstreams: lines(value) }); await loadNetwork(); setNote("Saved."); }
        catch (e) { setError(errText(e)); } finally { setBusy(false); }
      }}>
        <label class="dm-field"><span>Servers</span><input value={value} onInput={(e) => setValue(e.currentTarget.value)} /></label>
        <button type="submit" disabled={busy}>Save</button>
      </form>
    </section>
  );
}

function Clients({ d }: { d: NetDns }) {
  const c = d.clients;
  const stale = c.full.filter((x) => x.needs_update).map((x) => x.name);
  const [dns1, setDns1] = useState(c.dns[0] ?? "");
  const [dns2, setDns2] = useState(c.dns[1] ?? "");
  useEffect(() => { setDns1(c.dns[0] ?? ""); setDns2(c.dns[1] ?? ""); }, [c.dns.join()]);
  const [override, setOverride] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  async function run(fn: () => Promise<unknown>, done: string) {
    setBusy(true); setError(""); setNote("");
    try { await fn(); await loadNetwork(); setNote(done); } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  return (
    <section class="dm-section">
      <h2 class="ph-section">What VPN devices use</h2>
      <p class="dm-muted">New devices use {c.dns.join(", ") || "nothing set"}.</p>
      {error && <p class="dm-error" role="alert">{error}</p>}
      {note && <p class="dm-ok" role="status">{note}</p>}
      <label class="dm-field"><span>First DNS server</span><input value={dns1} onInput={(e) => setDns1(e.currentTarget.value)} /></label>
      <label class="dm-field"><span>Second DNS server</span><input value={dns2} onInput={(e) => setDns2(e.currentTarget.value)} /></label>
      <label class="dm-check"><input type="checkbox" checked={override} onChange={(e) => setOverride(e.currentTarget.checked)} /> Save even if the test fails</label>
      <div class="dm-actions">
        <button type="button" disabled={busy} onClick={() => void run(() => call("dns.save", { dns1, dns2, override }), "Saved.")}>Save</button>
        <button type="button" disabled={busy} onClick={() => void run(() => call("server.dns_apply"), "This server's DNS is in use.")}>Use this server's DNS</button>
        {stale.length > 0 && <button type="button" disabled={busy} onClick={() => void confirmRewrite(stale, () => run(() => call("dns.rewrite", { clients: stale }), "Device configs updated."))}>Rewrite {stale.length} config{stale.length === 1 ? "" : "s"}</button>}
      </div>
    </section>
  );
}
