// The Find apps and DNS test windows.
import { useState } from "preact/hooks";
import { call, read } from "../../../src/api";
import { ask } from "../../../src/modal";
import { loadServices } from "../../../src/store";
import { errText } from "./common";
import { type Found, hostOnly, RECORDS } from "./types";

type Server = { host_id: string; name: string };

export function openFindApps() {
  return ask<void>("Find what runs on your servers", () => <FindAppsWindow />, true);
}

function FindAppsWindow() {
  const [left, setLeft] = useState<number | null>(null);
  const [rows, setRows] = useState<(Found & { server: string })[]>([]);
  const [missed, setMissed] = useState<string[]>([]);
  const [busyAdd, setBusyAdd] = useState("");
  const [error, setError] = useState("");
  const [note, setNote] = useState("");

  async function look() {
    setRows([]);
    setMissed([]);
    setError("");
    setNote("");
    setLeft(1);
    let servers: Server[] = [];
    try {
      servers = (await read<{ servers: Server[] }>("docker.servers")).servers;
    } catch (e) {
      setMissed([errText(e)]);
    }
    setLeft(servers.length);
    await Promise.all(
      servers.map((s) =>
        read<{ apps: Found[] }>("services.find_apps", { host_id: s.host_id })
          .then((r) => setRows((now) => [...now, ...r.apps.map((a) => ({ ...a, server: s.name }))]), (e) => setMissed((m) => [...m, `${s.name}: ${errText(e)}`]))
          .finally(() => setLeft((n) => (n ?? 1) - 1)),
      ),
    );
  }

  async function add(r: Found & { server: string }) {
    setBusyAdd(r.address);
    setError("");
    setNote("");
    try {
      await call("services.save", { kind: "web", address: r.address, name: r.name, insecure: r.insecure, expected: r.expected, link: "same" });
      await loadServices();
      setRows((now) => now.filter((x) => x !== r));
      setNote(`${r.name} is on the list.`);
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusyAdd("");
    }
  }

  const busy = left !== null && left > 0;
  return (
    <div class="ap-window">
      <p class="ap-muted">Looks at the containers on your managed servers for ones with a web page on a port of their own. Check one behind a proxy by its address.</p>
      <div class="ap-actions">
        <button type="button" class="dk-btn primary" disabled={busy} onClick={() => void look()}>
          {busy ? `Looking… ${left} to go` : left === null ? "Look now" : "Look again"}
        </button>
      </div>
      {left === 0 && !rows.length && !missed.length && <p class="ap-muted" role="status">Nothing new found.</p>}
      {note && <p class="ap-ok" role="status">{note}</p>}
      {error && <p class="ap-err" role="alert">{error}</p>}
      {missed.map((m) => <p class="ap-err" role="alert" key={m}>{m}</p>)}
      {rows.length > 0 && (
        <ul class="ap-rows">
          {rows.map((r) => (
            <li key={r.address} class="ap-rowline">
              <span class="ap-titlerow">
                <strong>{r.name}</strong>
                <small>{r.server} · {hostOnly(r.address)}</small>
              </span>
              <button type="button" class="ap-btn" disabled={!!busyAdd} onClick={() => void add(r)}>{busyAdd === r.address ? "Adding…" : "Add"}</button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

type DnsRow = { server: string; who: string; ok: boolean; ms: number; rcode: number | null; said: string; records: { type: string; value: string; ttl: number }[] };
type Answer = { name: string; type: string; rows: DnsRow[] };
const DNS_NAMES: Record<string, string> = { "1.1.1.1": "Cloudflare", "8.8.8.8": "Google", "9.9.9.9": "Quad9", "149.112.112.112": "Quad9" };
const DNS_VALUES = (r: DnsRow) => r.records.map((x) => x.value).sort().join(" ");
const DNS_SAID: Record<string, string> = { NXDOMAIN: "No such name", NOERROR: "No record of this kind", SERVFAIL: "The server failed", REFUSED: "The server refused" };
const dnsTtl = (s: number) => (s >= 7200 ? `${Math.round(s / 3600)} h` : s >= 120 ? `${Math.round(s / 60)} min` : `${s} s`);

function verdict(a: Answer): { ok: boolean; text: string } {
  const said = a.rows.filter((r) => r.ok);
  const own = a.rows.find((r) => r.who === "This VPN's DNS");
  const others = said.filter((r) => r !== own);
  if (!said.length) return { ok: false, text: "No DNS server answered." };
  if (own?.ok && own.records.some((x) => x.value === "0.0.0.0" || x.value === "::")) return { ok: false, text: "Your VPN's DNS blocks this name. The others know it." };
  if (own && !own.ok) return { ok: false, text: "Your VPN's DNS does not answer. The others do." };
  if (own?.records.length && others.every((r) => !r.records.length)) return { ok: true, text: "Only your VPN's DNS knows this name: it is an internal one." };
  if (said.every((r) => !r.records.length)) return { ok: false, text: `Nobody has a ${a.type} record for this name.` };
  const kinds = new Set(said.map(DNS_VALUES)).size;
  if (said.length < a.rows.length) return { ok: false, text: `${a.rows.length - said.length} of ${a.rows.length} servers did not answer.` };
  if (kinds === 1) return { ok: true, text: "Every server gives the same answer." };
  return { ok: true, text: "The answers differ. That is normal for large sites and right after a change." };
}

export function DnsTest() {
  const [name, setName] = useState("");
  const [record, setRecord] = useState("A");
  const [server, setServer] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [a, setA] = useState<Answer | null>(null);
  const sum = a && verdict(a);
  return (
    <div class="ap-window">
      <form
        class="ap-dnsask"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError("");
          try {
            setA(await read<Answer>("services.dns_lookup", { name: name.trim(), record, server: server.trim() }));
          } catch (x) {
            setA(null);
            setError(errText(x));
          } finally {
            setBusy(false);
          }
        }}
      >
        <label class="dk-field">
          <span>Name</span>
          <input autocapitalize="off" autocomplete="off" spellcheck={false} placeholder="example.com" value={name} onInput={(e) => setName(e.currentTarget.value)} />
        </label>
        <label class="dk-field">
          <span>Record</span>
          <select value={record} onChange={(e) => setRecord(e.currentTarget.value)}>{RECORDS.map((r) => <option key={r}>{r}</option>)}</select>
        </label>
        <label class="dk-field">
          <span>Also ask (optional)</span>
          <input inputMode="decimal" placeholder="192.168.1.1" value={server} onInput={(e) => setServer(e.currentTarget.value)} />
        </label>
        <button class="dk-btn primary" type="submit" disabled={busy || !name.trim()}>{busy ? "Asking…" : "Look up"}</button>
      </form>
      {error && <p class="ap-err" role="alert">{error}</p>}
      {a && sum && (
        <>
          <p role="status" class={sum.ok ? "ap-ok" : "ap-err"}>{sum.text}</p>
          <ul class="ap-rows">
            {a.rows.map((r) => (
              <li key={r.server} class="ap-dnsrow">
                <span class="ap-titlerow">
                  <strong>{r.who || DNS_NAMES[r.server] || "Your server"}</strong>
                  <small class="ap-num">{r.server}</small>
                </span>
                <span class="ap-ans ap-num">
                  {r.records.length ? (
                    r.records.map((x, i) => (
                      <span key={i}>{x.type !== a.type ? `${x.type} ` : ""}{x.value} <small>{dnsTtl(x.ttl)}</small></span>
                    ))
                  ) : (
                    <span class={r.ok ? "ap-muted" : "ap-bad"}>{r.ok ? (DNS_SAID[r.said] ?? r.said) : "No answer"}</span>
                  )}
                </span>
                <span class="ap-num ap-muted">{r.ok ? `${r.ms} ms` : "—"}</span>
              </li>
            ))}
          </ul>
        </>
      )}
      {!a && !error && <p class="ap-muted">Asks this VPN's DNS, the server it asks itself, and Cloudflare, Google and Quad9.</p>}
    </div>
  );
}
