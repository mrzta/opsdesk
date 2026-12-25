// DNS test: one name asked at several servers at once, side by side.
import { useState } from "preact/hooks";
import { read } from "../../api";
import { errMessage } from "../network/common";
import { RECORDS } from "./form";
import "../../../desktop/screens/devices/phone-machines.css";

type Row = { server: string; who: string; ok: boolean; ms: number; rcode: number | null; said: string; records: { type: string; value: string; ttl: number }[] };
type Answer = { name: string; type: string; rows: Row[] };

const NAMES: Record<string, string> = { "1.1.1.1": "Cloudflare", "8.8.8.8": "Google", "9.9.9.9": "Quad9", "149.112.112.112": "Quad9" };
const values = (r: Row) => r.records.map((x) => x.value).sort().join(" ");
const SAID: Record<string, string> = { NXDOMAIN: "No such name", NOERROR: "No record of this kind", SERVFAIL: "The server failed", REFUSED: "The server refused" };
const ttl = (s: number) => (s >= 7200 ? `${Math.round(s / 3600)} h` : s >= 120 ? `${Math.round(s / 60)} min` : `${s} s`);

/** What the answers mean together, in one sentence. */
function verdict(a: Answer): { ok: boolean; text: string } {
  const said = a.rows.filter((r) => r.ok);
  const own = a.rows.find((r) => r.who === "This VPN's DNS");
  const others = said.filter((r) => r !== own);
  if (!said.length) return { ok: false, text: "No DNS server answered." };
  if (own?.ok && own.records.some((x) => x.value === "0.0.0.0" || x.value === "::")) return { ok: false, text: "Your VPN's DNS blocks this name. The others know it." };
  if (own && !own.ok) return { ok: false, text: "Your VPN's DNS does not answer. The others do." };
  if (own?.records.length && others.every((r) => !r.records.length)) return { ok: true, text: "Only your VPN's DNS knows this name: it is an internal one." };
  if (said.every((r) => !r.records.length)) return { ok: false, text: `Nobody has a ${a.type} record for this name.` };
  const kinds = new Set(said.map(values)).size;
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
    <>
      <form
        class="dns-ask"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError("");
          try {
            setA(await read<Answer>("services.dns_lookup", { name: name.trim(), record, server: server.trim() }));
          } catch (x) {
            setA(null);
            setError(errMessage(x));
          } finally {
            setBusy(false);
          }
        }}
      >
        <label class="field grow">
          <span>Name</span>
          <input autocapitalize="off" autocomplete="off" spellcheck={false} placeholder="example.com" value={name} onInput={(e) => setName(e.currentTarget.value)} />
        </label>
        <label class="field">
          <span>Record</span>
          <select value={record} onChange={(e) => setRecord(e.currentTarget.value)}>{RECORDS.map((r) => <option key={r}>{r}</option>)}</select>
        </label>
        <label class="field">
          <span>Also ask (optional)</span>
          <input inputMode="decimal" placeholder="192.168.1.1" value={server} onInput={(e) => setServer(e.currentTarget.value)} />
        </label>
        <button class="btn" type="submit" disabled={busy || !name.trim()}>{busy ? "Asking…" : "Look up"}</button>
      </form>
      {error && <p class="error" role="alert">{error}</p>}
      {a && sum && (
        <>
          <p role="status" class={sum.ok ? "ok-note" : "error"}>{sum.text}</p>
          <ul class="rows dns-rows">
            {a.rows.map((r) => (
              <li key={r.server}>
                <span class="two">
                  <strong>{r.who || NAMES[r.server] || "Your server"}</strong>
                  <small class="num">{r.server}</small>
                </span>
                <span class="ans num">
                  {r.records.length ? r.records.map((x, i) => <span key={i}>{x.type !== a.type ? `${x.type} ` : ""}{x.value} <small>{ttl(x.ttl)}</small></span>) : <span class={r.ok ? "s" : "bad-text"}>{r.ok ? (SAID[r.said] ?? r.said) : "No answer"}</span>}
                </span>
                <span class="num s nw">{r.ok ? `${r.ms} ms` : "—"}</span>
              </li>
            ))}
          </ul>
        </>
      )}
      {!a && !error && <p class="s">Asks this VPN's DNS, the server it asks itself, and Cloudflare, Google and Quad9.</p>}
    </>
  );
}
