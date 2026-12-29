// Settings of the DNS: what the names of the devices end in, names added by hand, and the block lists.
import { useState } from "preact/hooks";
import { Said, useAct } from "./act";
import { call, read } from "./api";
import { day, useRead } from "./data";

type Named = { names: { name: string; address: string }[]; ending: string; alone: boolean; clashes: { name: string; public: string }[] };

/** The ending is the owner's choice, and none is assumed: before that there are no names. */
export function Names() {
  const { data, error, again } = useRead(() => read<Named>("names.list"));
  const act = useAct(again);
  const [ending, setEnding] = useState<string | null>(null); // null: not being changed
  const [name, setName] = useState("");
  const [address, setAddress] = useState("");
  const choose = async (e: Event) => {
    e.preventDefault();
    if (await act.run(() => call("names.ending", { ending: ending ?? "" }), () => (ending ? "Saved. Devices have the new names within a minute." : "There are no names now."))) setEnding(null);
  };
  const add = async (e: Event) => {
    e.preventDefault();
    if (await act.run(() => call("names.set", { name, address }))) {
      setName("");
      setAddress("");
    }
  };
  const has = !!data?.ending;
  const typed = (e: { currentTarget: HTMLInputElement }) => setEnding(e.currentTarget.value);
  return (
    <section>
      <h3>Names</h3>
      <p class="muted">Devices can reach each other by name instead of by address: what the device is called, and the ending that you choose here.</p>
      {error && <p class="error" role="alert">{error}</p>}
      <Said act={act} />
      {data && has && ending === null && (
        <div class="line">
          <span><strong>Names end in <span class="mono">.{data.ending}</span></strong><small>{data.alone ? "This server alone answers for it" : "Only your devices' names are answered here. Everything else in it is asked in the public DNS"}</small></span>
          <button type="button" class="btn secondary" disabled={act.busy} onClick={() => setEnding(data.ending)}>Change</button>
        </div>
      )}
      {data && (!has || ending !== null) && (
        <form class="form" onSubmit={(e) => void choose(e)}>
          <label class="field">
            <span>Ending of the names</span>
            <input maxLength={100} autocapitalize="off" spellcheck={false} value={ending ?? ""} onInput={typed} />
            <small>A domain or subdomain of yours, like vpn.example.com, or one that only exists here, like home.internal. {has ? "Empty: no names any more." : "Until you choose one there are no names."}</small>
          </label>
          <div class="btn-row">
            <button class="btn" disabled={act.busy || ending === null || ending === data.ending}>{act.busy ? "Saving…" : "Save"}</button>
            {has && <button type="button" class="btn secondary" onClick={() => setEnding(null)}>Cancel</button>}
          </div>
        </form>
      )}
      {!!data?.clashes.length && (
        <div class="warn" role="status">
          These names also exist in the public DNS. Devices on the VPN get your device instead:
          <ul>{data.clashes.map((c) => <li key={c.name}><span class="mono">{c.name}</span> is {c.public} there</li>)}</ul>
          Rename the device, or choose a subdomain.
        </div>
      )}
      {has && (
        <>
          <h4>Names added by hand</h4>
          <p class="muted">For what has no app, like a printer in a network that a PC shares.</p>
          {data!.names.map((n) => (
            <div class="line" key={n.name}>
              <span><strong class="mono">{n.name}.{data!.ending}</strong><small class="mono">{n.address}</small></span>
              <button type="button" class="btn secondary" disabled={act.busy} aria-label={`Remove ${n.name}`} onClick={() => void act.run(() => call("names.remove", { name: n.name }))}>Remove</button>
            </div>
          ))}
          <form class="form" onSubmit={(e) => void add(e)}>
            <div class="pair">
              <label class="field"><span>Name</span><input required maxLength={63} placeholder="printer" autocapitalize="off" spellcheck={false} value={name} onInput={(e) => setName(e.currentTarget.value)} /></label>
              <label class="field"><span>Address</span><input required placeholder="192.168.1.20" inputMode="decimal" value={address} onInput={(e) => setAddress(e.currentTarget.value)} /></label>
            </div>
            <div class="btn-row"><button class="btn secondary" disabled={act.busy || !name || !address}>{act.busy ? "Saving…" : "Add name"}</button></div>
          </form>
        </>
      )}
    </section>
  );
}

type Blocking = {
  enabled: boolean;
  nightly: boolean;
  lists: string[];
  counts: Record<string, number>;
  presets: { label: string; url: string }[];
  allow: string[];
  domains_blocked: number;
  lists_updated: number;
  lists_error: string;
};
const MOST = 8;

/** Which lists block names, and what is never blocked. */
export function BlockLists() {
  const { data, error, again } = useRead(() => read<{ network: { dns: { service: { installed: boolean }; blocking: Blocking } } }>("network.summary").then((r) => r.network.dns));
  const act = useAct(again);
  const [url, setUrl] = useState("");
  const [old, setOld] = useState(""); // the list whose address is being changed
  const [domain, setDomain] = useState("");
  if (data && !data.service.installed) return null;
  const b = data?.blocking;
  const send = (lists: string[]) => call<{ list_errors: string[] }>("dns.server_save", { part: "blocking", blocking: b!.enabled, nightly: b!.nightly, lists });
  const save = async (lists: string[], fresh = "") =>
    !!(await act.run(async () => {
      const r = await send(lists);
      const failed = r.list_errors.find((x) => x.startsWith(fresh + ":"));
      if (fresh && failed && !b!.counts[fresh]) { // it never gave a name: the lists are as before
        await send(b!.lists);
        throw new Error(`This list could not be used, so nothing was changed. ${failed.slice(fresh.length + 1).trim()}`);
      }
      return r;
    }, (r) => (r.list_errors.length ? `Saved, but not every list could be fetched: ${r.list_errors.join("; ")}` : "Saved.")));
  const put = async (e: Event) => {
    e.preventDefault();
    const address = url.trim();
    if (await save(old ? b!.lists.map((x) => (x === old ? address : x)) : [...b!.lists, address], address)) {
      setUrl("");
      setOld("");
    }
  };
  const never = (allow: string[], done: () => void) => void act.run(() => call("dns.server_save", { part: "allow", allow })).then((r) => r && done());
  const label = (address: string) => b?.presets.find((p) => p.url === address)?.label ?? new URL(address).hostname;
  const more = b?.presets.filter((p) => !b.lists.includes(p.url)) ?? [];
  return (
    <section>
      <h3>Block lists</h3>
      {error && <p class="error" role="alert">{error}</p>}
      <Said act={act} />
      {b && (
        <>
          <p class="muted">
            {b.enabled ? `${b.domains_blocked.toLocaleString()} names are blocked. ` : "Block ads is off, so these lists wait. "}
            {b.lists_updated ? `Fetched ${day(b.lists_updated)}${b.nightly ? ", and again every night" : ""}.` : ""}
          </p>
          {b.lists_error && <p class="warn" role="status">{b.lists_error}</p>}
          {b.lists.map((address) => (
            <div class="line" key={address}>
              <span><strong>{label(address)}</strong><small class="mono">{address}</small><small>{(b.counts[address] ?? 0).toLocaleString()} names</small></span>
              <button type="button" class="btn secondary" disabled={act.busy} aria-label={`Change ${label(address)}`} onClick={() => (setOld(address), setUrl(address))}>Change</button>
              <button type="button" class="btn secondary" disabled={act.busy} aria-label={`Remove ${label(address)}`} onClick={() => void save(b.lists.filter((x) => x !== address))}>Remove</button>
            </div>
          ))}
          {(b.lists.length < MOST || old) ? (
            <form class="form" onSubmit={(e) => void put(e)}>
              <label class="field">
                <span>{old ? "New address of this list" : "Add a list by its address"}</span>
                <input type="url" required pattern="https://.+" placeholder="https://" value={url} onInput={(e) => setUrl(e.currentTarget.value)} />
                <small>A text file over https: plain domains, a hosts file, dnsmasq or adblock rules.</small>
              </label>
              <div class="btn-row">
                <button class="btn" disabled={act.busy || !url || url === old}>{act.busy ? "Fetching…" : old ? "Change list" : "Add list"}</button>
                {old && <button type="button" class="btn secondary" onClick={() => (setOld(""), setUrl(""))}>Cancel</button>}
              </div>
            </form>
          ) : <p class="muted">{MOST} lists are the most. Remove one to add another.</p>}
          {!old && !!more.length && b.lists.length < MOST && (
            <div class="btn-row">{more.map((p) => <button type="button" key={p.url} class="btn secondary" disabled={act.busy} onClick={() => void save([...b.lists, p.url], p.url)} title={p.label}>+ {p.label.split(" (")[0]}</button>)}</div>
          )}
          <h4>Never blocked</h4>
          <p class="muted">A domain here works on every device, with everything below it.</p>
          {b.allow.map((d) => (
            <div class="line" key={d}>
              <span><strong class="mono">{d}</strong></span>
              <button type="button" class="btn secondary" disabled={act.busy} aria-label={`Block ${d} again`} onClick={() => never(b.allow.filter((x) => x !== d), () => {})}>Remove</button>
            </div>
          ))}
          <form class="form" onSubmit={(e) => (e.preventDefault(), never([...b.allow, domain], () => setDomain("")))}>
            <label class="field"><span>Domain</span><input required placeholder="example.com" autocapitalize="off" spellcheck={false} value={domain} onInput={(e) => setDomain(e.currentTarget.value)} /></label>
            <div class="btn-row"><button class="btn secondary" disabled={act.busy || !domain}>{act.busy ? "Saving…" : "Never block"}</button></div>
          </form>
        </>
      )}
    </section>
  );
}
