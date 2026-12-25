// Devices → Select: one action on several VPN devices.
import { useState } from "preact/hooks";
import { ApiFailure, call } from "../api";
import { load } from "../store";
import { sayWarnings } from "../modal";

type Result = { name: string; ok: boolean; error: string; warnings?: string[] };
const ACTIONS = [
  ["disable", "Turn off"],
  ["enable", "Turn on"],
  ["expiry", "Set an end date"],
  ["rewrite-dns", "Update their DNS"],
  ["remove", "Remove"],
] as const;

export function BulkBar({ names, clear }: { names: string[]; clear: () => void }) {
  const [action, setAction] = useState<string>("disable");
  const [date, setDate] = useState("");
  const [sure, setSure] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [failed, setFailed] = useState<Result[] | null>(null);
  const n = names.length;
  async function go(e: Event) {
    e.preventDefault();
    setBusy(true);
    setErr("");
    setFailed(null);
    try {
      const r = await call<{ results: Result[] }>("clients.bulk", {
        action, names, ...(action === "expiry" ? { expiry: "at", at: `${date}T23:59` } : {}), ...(action === "remove" ? { confirm: String(n) } : {}),
      });
      sayWarnings(r.results.flatMap((x) => x.warnings ?? []));
      await load();
      setFailed(r.results.filter((x) => !x.ok));
      setSure(false);
      clear();
    } catch (x) {
      setErr(x instanceof ApiFailure ? x.error.message : String(x));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form class="card flow" onSubmit={go} aria-label="Change selected devices">
      <div class="toolbar">
        <strong>{n} selected</strong>
        <select id="bulkAction" aria-label="Action" value={action} onChange={(e) => (setAction(e.currentTarget.value), setSure(false))}>
          {ACTIONS.map(([k, label]) => <option value={k}>{label}</option>)}
        </select>
        {action === "expiry" && <input id="bulkDate" type="date" aria-label="End date" required value={date} onInput={(e) => setDate(e.currentTarget.value)} />}
        <button class={action === "remove" ? "btn danger" : "btn"} type="submit" disabled={busy || !n || (action === "remove" && !sure)}>{busy ? "Working…" : "Apply"}</button>
      </div>
      {action === "remove" && n > 0 && (
        <label class="check"><input id="bulkSure" type="checkbox" checked={sure} onChange={(e) => setSure(e.currentTarget.checked)} /> Remove {n} device{n === 1 ? "" : "s"} and {n === 1 ? "its" : "their"} VPN keys for good. Managed servers are no longer managed.</label>
      )}
      {err && <p class="error" role="alert">{err}</p>}
      {failed && (failed.length ? <p class="error" role="alert">{failed.map((x) => `${x.name}: ${x.error}`).join("; ")}</p> : <p class="ok-note" role="status">Done.</p>)}
    </form>
  );
}
