// What one server offers. It is asked first: only what it can really do is shown.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../../src/api";
import { errText } from "../../pieces";
import { setNode, type LinkNode } from "./data";
import type { Act } from "./parts";

export function Offer({ name, now, act, close }: { name: string; now?: LinkNode; act: Act; close: () => void }) {
  const [facts, setFacts] = useState<{ exit_ok: boolean; lans: string[] } | null>(null);
  const [error, setError] = useState("");
  const [exit, setExit] = useState(now?.exit ?? false);
  const [lans, setLans] = useState<string[]>(now?.lans ?? []);
  const load = () => {
    setError("");
    read<{ exit_ok: boolean; lans: string[] }>("links.node_facts", { name }).then(setFacts, (e) => setError(errText(e)));
  };
  useEffect(load, [name]);
  const cancel = <button type="button" class="dk-btn" onClick={close}>Cancel</button>;
  if (!facts) {
    return (
      <>
        {error ? <p class="dk-err" role="alert">{error}</p> : <p class="dk-muted" role="status">Asking {name} what it can offer…</p>}
        <div class="nt-head">
          {error && <button type="button" class="dk-btn" onClick={load}>Try again</button>}
          {cancel}
        </div>
      </>
    );
  }
  const all = [...new Set([...facts.lans, ...lans])];
  return (
    <form
      class="nt-form"
      onKeyDown={(e) => e.key === "Escape" && close()}
      onSubmit={async (e) => {
        e.preventDefault();
        const r = await act.run(() => setNode(name, exit, lans), (x) => x.note || (exit || lans.length ? `${name} is set up.` : `${name} offers nothing any more.`));
        if (r) close();
      }}
    >
      <label class="nt-tick">
        <input type="checkbox" autoFocus checked={exit} disabled={!facts.exit_ok && !exit} onChange={(e) => setExit(e.currentTarget.checked)} />
        <span>Exit node: devices you choose can use its internet connection</span>
      </label>
      {!facts.exit_ok && <p class="dk-muted">{name} sends its own internet traffic through the VPN, so it can't be an exit node.</p>}
      {all.map((n) => (
        <label class="nt-tick" key={n}>
          <input type="checkbox" checked={lans.includes(n)} onChange={(e) => setLans(e.currentTarget.checked ? [...lans, n] : lans.filter((x) => x !== n))} />
          <span>Offer its local network {n}</span>
        </label>
      ))}
      {!all.length && <p class="dk-muted">It is on no private network, so it has no LAN to offer.</p>}
      {now?.exit && !exit && now.devices.length > 0 && <p class="dk-muted">{now.devices.join(", ")} will use this server's internet connection again.</p>}
      <div class="nt-head">
        <button type="submit" class="dk-btn primary" disabled={act.busy}>{act.busy ? "Setting up…" : "Save"}</button>
        {cancel}
      </div>
    </form>
  );
}
