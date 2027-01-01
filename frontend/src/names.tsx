// Settings of the DNS: what the names of the devices end in, names added by hand, and the block lists.
import { Plus } from "lucide-preact";
import { useState } from "preact/hooks";
import { Said, Switch, useAct } from "./act";
import { call, read } from "./api";
import { day, type PartState, useRead } from "./data";
import { Section, Waiting } from "./parts";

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
    <Section title="Names" lead="Devices can reach each other by name instead of by address: the name of the device, and the ending that you choose here.">
      {error && <p class="error" role="alert">{error}</p>}
      <Said act={act} />
      {!data && !error && <div class="card"><Waiting rows={2} /></div>}
      {data && has && ending === null && (
        <div class="card">
          <div class="line">
            <span><strong>Names end in <span class="mono">.{data.ending}</span></strong><small>{data.alone ? "Only this server answers for names with this ending." : "Only the names of your devices are answered here. Other names with this ending are looked up on the internet."}</small></span>
            <button type="button" class="btn secondary" disabled={act.busy} aria-label="Change the ending of the names" onClick={() => setEnding(data.ending)}>Change</button>
          </div>
        </div>
      )}
      {data && (!has || ending !== null) && (
        <form class="card pad form" onSubmit={(e) => void choose(e)}>
          <label class="field">
            <span>Ending of the names</span>
            <input maxLength={100} placeholder="home.internal" autocapitalize="off" spellcheck={false} value={ending ?? ""} onInput={typed} />
            <small>A domain of yours, like vpn.example.com, or one that only exists here, like home.internal. {has ? "Leave it empty to have no names any more." : "Until you choose one, devices have no names."}</small>
          </label>
          <div class="btn-row">
            <button class="btn" disabled={act.busy || ending === null || ending === data.ending}>{act.busy ? "Saving…" : "Save"}</button>
            {has && <button type="button" class="btn secondary" onClick={() => setEnding(null)}>Cancel</button>}
          </div>
        </form>
      )}
      {!!data?.clashes.length && (
        <div class="warn" role="status">
          <p>These names also exist on the internet. Devices on the VPN get your device instead:</p>
          <ul>{data.clashes.map((c) => <li key={c.name}><span class="mono">{c.name}</span> is {c.public} there</li>)}</ul>
          <p>Rename the device, or choose another ending.</p>
        </div>
      )}
      {has && (
        <>
          <h3>Names you add yourself</h3>
          <p class="muted">For what has no app, like a printer in a network that a PC shares.</p>
          <div class="card">
            {data!.names.map((n) => (
              <div class="line" key={n.name}>
                <span><strong>{n.name}<span class="muted">.{data!.ending}</span></strong><small class="mono">{n.address}</small></span>
                <button type="button" class="btn secondary" disabled={act.busy} aria-label={`Remove ${n.name}`} onClick={() => void act.run(() => call("names.remove", { name: n.name }), () => `${n.name} is removed.`)}>Remove</button>
              </div>
            ))}
            <form class="line adds" onSubmit={(e) => void add(e)}>
              <label class="field"><span>Name</span><input required maxLength={63} placeholder="printer" autocapitalize="off" spellcheck={false} value={name} onInput={(e) => setName(e.currentTarget.value)} /></label>
              <label class="field"><span>Address</span><input required placeholder="192.168.1.20" inputMode="decimal" value={address} onInput={(e) => setAddress(e.currentTarget.value)} /></label>
              <button class="btn secondary" disabled={act.busy || !name || !address}>{act.busy ? "Saving…" : "Add name"}</button>
            </form>
          </div>
        </>
      )}
    </Section>
  );
}

type Blocking = {
  enabled: boolean;
  nightly: boolean;
  queries_today: number;
  blocked_pct_today: number;
  lists: string[];
  counts: Record<string, number>;
  presets: { label: string; url: string }[];
  allow: string[];
  domains_blocked: number;
  lists_updated: number;
  lists_error: string;
};
const MOST = 8;

/** Ads and trackers: on or off, which lists say what is blocked, and what never is. */
export function AdBlocking() {
  const { data, error, again } = useRead(() => read<{ network: { dns: { state: PartState; service: { installed: boolean }; blocking: Blocking } } }>("network.summary").then((r) => r.network.dns));
  const act = useAct(again);
  const [url, setUrl] = useState("");
  const [old, setOld] = useState(""); // the list whose address is being changed
  const [domain, setDomain] = useState("");
  const lead = "Stops ads and trackers on every device that uses the DNS of this VPN.";
  if (!data) return <Section title="Ad blocking" lead={lead}>{error ? <p class="error" role="alert">{error}</p> : <div class="card"><Waiting rows={3} /></div>}</Section>;
  if (!data.service.installed) return <Section title="Ad blocking" lead={lead}><p class="card pad">The DNS of this VPN is not set up on this server, so it can not block ads.</p></Section>;
  const b = data.blocking;
  const send = (lists: string[]) => call<{ list_errors: string[] }>("dns.server_save", { part: "blocking", blocking: b.enabled, nightly: b.nightly, lists });
  const save = async (lists: string[], fresh = "") =>
    !!(await act.run(async () => {
      const r = await send(lists);
      const failed = r.list_errors.find((x) => x.startsWith(fresh + ":"));
      if (fresh && failed && !b.counts[fresh]) { // it never gave a name: the lists are as before
        await send(b.lists);
        throw new Error(`This list could not be used, so nothing was changed. ${failed.slice(fresh.length + 1).trim()}`);
      }
      return r;
    }, (r) => (r.list_errors.length ? `Saved, but not every list could be fetched: ${r.list_errors.join("; ")}` : "Saved.")));
  const put = async (e: Event) => {
    e.preventDefault();
    const address = url.trim();
    if (await save(old ? b.lists.map((x) => (x === old ? address : x)) : [...b.lists, address], address)) {
      setUrl("");
      setOld("");
    }
  };
  const never = (allow: string[], done: () => void) => void act.run(() => call("dns.server_save", { part: "allow", allow })).then((r) => r && done());
  const label = (address: string) => b.presets.find((p) => p.url === address)?.label ?? new URL(address).hostname;
  const more = b.presets.filter((p) => !b.lists.includes(p.url));
  const turn = (on: boolean) => void act.run(() => call("dns.server_save", {
    part: "blocking", blocking: on, nightly: on || b.nightly,
    lists: b.lists.length ? b.lists : b.presets.slice(0, 1).map((p) => p.url),
  }), () => "");
  return (
    <Section title="Ad blocking" lead={lead}>
      {error && <p class="error" role="alert">{error}</p>}
      <Said act={act} />
      {data.state.tone === "bad" && <p class="error" role="status">{data.state.detail || data.state.label}</p>}
      <div class="card">
        <div class="line">
          <span><strong>Block ads</strong><small>{b.enabled ? `${b.queries_today.toLocaleString()} lookups today, ${b.blocked_pct_today}% blocked. ${b.domains_blocked.toLocaleString()} names are on the lists.` : "Off. The lists below are kept."}</small></span>
          <Switch on={b.enabled} label="Block ads" busy={act.busy} onChange={turn} />
        </div>
      </div>
      <h3>Block lists</h3>
      {b.lists_error ? <p class="warn" role="status">{b.lists_error}</p> : !!b.lists_updated && <p class="muted">Fetched {day(b.lists_updated)}{b.nightly && ", and again every night"}.</p>}
      <div class="card">
        {b.lists.map((address) => (
          <div class="line" key={address}>
            <span><strong>{label(address)}</strong><small class="cut" title={address}>{address}</small><small>{(b.counts[address] ?? 0).toLocaleString()} names</small></span>
            <button type="button" class="btn secondary" disabled={act.busy} aria-label={`Change ${label(address)}`} onClick={() => (setOld(address), setUrl(address))}>Change</button>
            <button type="button" class="btn secondary" disabled={act.busy} aria-label={`Remove ${label(address)}`} onClick={() => void save(b.lists.filter((x) => x !== address))}>Remove</button>
          </div>
        ))}
        {(b.lists.length < MOST || old) ? (
          <div class="pad flow">
            {!old && !!more.length && (
              <div class="flow tight">
                <span class="label">Add a known list</span>
                <div class="btn-row">{more.map((p) => <button type="button" key={p.url} class="btn secondary" disabled={act.busy} onClick={() => void save([...b.lists, p.url], p.url)} title={p.label}><Plus size={14} aria-hidden="true" />{p.label.split(" (")[0]}</button>)}</div>
              </div>
            )}
            <form class="form" onSubmit={(e) => void put(e)}>
              <label class="field">
                <span>{old ? "New address of this list" : "Or add a list by its address"}</span>
                <input type="url" required pattern="https://.+" placeholder="https://" value={url} onInput={(e) => setUrl(e.currentTarget.value)} />
                <small>A text file with one domain on each line, a hosts file, or dnsmasq or adblock rules.</small>
              </label>
              <div class="btn-row">
                <button class="btn secondary" disabled={act.busy || !url || url === old}>{act.busy ? "Fetching…" : old ? "Change list" : "Add list"}</button>
                {old && <button type="button" class="btn secondary" onClick={() => (setOld(""), setUrl(""))}>Cancel</button>}
              </div>
            </form>
          </div>
        ) : <p class="pad muted">There can be {MOST} lists. Remove one to add another.</p>}
      </div>
      <h3>Never blocked</h3>
      <p class="muted">These domains, and everything below them, work on every device.</p>
      <div class="card">
        {b.allow.map((d) => (
          <div class="line" key={d}>
            <span><strong>{d}</strong></span>
            <button type="button" class="btn secondary" disabled={act.busy} aria-label={`Remove ${d}, so that it can be blocked again`} onClick={() => never(b.allow.filter((x) => x !== d), () => {})}>Remove</button>
          </div>
        ))}
        <form class="line adds" onSubmit={(e) => (e.preventDefault(), never([...b.allow, domain], () => setDomain("")))}>
          <label class="field"><span>Domain</span><input required placeholder="example.com" autocapitalize="off" spellcheck={false} value={domain} onInput={(e) => setDomain(e.currentTarget.value)} /></label>
          <button class="btn secondary" disabled={act.busy || !domain}>{act.busy ? "Saving…" : "Never block"}</button>
        </form>
      </div>
    </Section>
  );
}
