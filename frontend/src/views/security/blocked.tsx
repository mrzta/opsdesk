// Blocked addresses, for every machine with CrowdSec or for one: the website and the Windows app
// draw this same page, each with its own classes, menu and "Who is this?" (the Skin).
import type { ComponentChildren, FunctionComponent } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { ChevronDown } from "lucide-preact";
import { call, read } from "../../api";
import { confirmed } from "../../confirm-you";
import { copyText, failText } from "../../crash";
import { ago } from "../../format";
import { ask } from "../../modal";
import { serverNow } from "../../store";
import { fmtNum, untilText, useVisibleEffect, type CrowdSecResult, type LookupResult } from "./data";
import {
  buildBlocked, headline, isAddress, lookupLine, matches, names,
  type Answer, type Machine, type Row,
} from "./blocked-model";

type MenuItem = { label: string; run: () => void; danger?: boolean };
export type Skin = {
  btn: string; primary: string; secondary: string; link: string;
  form: string; field: string; input: string; select: string; grid: string; actions: string;
  muted: string; error: string; warn: string; ok: string;
  Explain: FunctionComponent<{ kind: string; subject: string; label?: string; area?: string }>;
  useMenu?: () => { open: (e: MouseEvent, items: MenuItem[], title?: string) => void; node: ComponentChildren };
  rowKeys?: (e: KeyboardEvent, actions: { remove?: () => void }) => void;
};

type Said = { ok: boolean; text: string };

/** The same change on several machines, one after another, with what each said. */
async function onEach(machines: Machine[], done: string, run: (m: Machine) => Promise<unknown>): Promise<Said[]> {
  const said: Said[] = [];
  for (const m of machines) {
    try {
      await confirmed(() => run(m));
      said.push({ ok: true, text: `${done} on ${m.name}.` });
    } catch (e) {
      said.push({ ok: false, text: `${m.name}: ${failText(e)}` });
    }
  }
  return said;
}

const Results = ({ said, skin }: { said: Said[]; skin: Skin }) => (
  <>{said.map((s) => <p key={s.text} class={s.ok ? skin.ok : skin.error} role={s.ok ? "status" : "alert"}>{s.text}</p>)}</>
);

type BlockOptions = {
  servers: Machine[];
  hostId?: string;
  ip?: string;
  /** Start on "every machine". */
  every?: boolean;
  onDone: (said: Said[]) => void;
};

function BlockForm({ servers, hostId, ip = "", every, onDone, skin, close }: BlockOptions & { skin: Skin; close: () => void }) {
  const [address, setAddress] = useState(ip);
  const [server, setServer] = useState(every && servers.length > 1 ? "*" : (servers.find((s) => s.host_id === hostId) ?? servers[0]).host_id);
  const [hours, setHours] = useState("24");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [said, setSaid] = useState<Said[]>([]);

  async function submit(e: Event) {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setSaid([]);
    const got = await onEach(servers.filter((s) => server === "*" || s.host_id === server), `Blocked ${address.trim()}`, (m) =>
      call("security.ban", { host_id: m.host_id, ip: address.trim(), hours: Number(hours), reason: reason.trim() }));
    setBusy(false);
    if (got.some((s) => s.ok)) onDone(got);
    if (got.every((s) => s.ok)) close();
    else setSaid(got);
  }

  return (
    <form class={skin.form} onSubmit={(e) => void submit(e)}>
      <p class={skin.muted}>CrowdSec will block this address from connecting. Addresses on private networks or one of your servers are refused.</p>
      <label class={skin.field}>
        <span>Address</span>
        <input class={skin.input} value={address} autoFocus={!ip} required placeholder="203.0.113.10" spellcheck={false}
          autoComplete="off" onInput={(e) => setAddress(e.currentTarget.value)} />
      </label>
      <div class={skin.grid}>
        <label class={skin.field}>
          <span>For how long</span>
          <select class={skin.select} value={hours} onChange={(e) => setHours(e.currentTarget.value)}>
            <option value="4">4 hours</option><option value="24">1 day</option><option value="168">1 week</option><option value="720">30 days</option>
          </select>
        </label>
        {servers.length > 1 && (
          <label class={skin.field}>
            <span>Machine</span>
            <select class={skin.select} value={server} onChange={(e) => setServer(e.currentTarget.value)}>
              <option value="*">Every machine with CrowdSec</option>
              {servers.map((s) => <option key={s.host_id} value={s.host_id}>{s.name}</option>)}
            </select>
          </label>
        )}
      </div>
      <label class={skin.field}>
        <span>Reason (optional)</span>
        <input class={skin.input} value={reason} placeholder="Repeated login attempts" maxLength={120} onInput={(e) => setReason(e.currentTarget.value)} />
      </label>
      <Results said={said} skin={skin} />
      <div class={skin.actions}>
        <button type="submit" class={skin.primary} disabled={busy || !address.trim()}>{busy ? "Blocking…" : "Block address"}</button>
        <button type="button" class={skin.secondary} disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function openBlock(skin: Skin, options: BlockOptions) {
  if (!options.servers.length) return;
  void ask<void>("Block an address", (close) => <BlockForm {...options} skin={skin} close={() => close()} />, true);
}

/** Every machine is read at once, and each shows as soon as it has answered. */
function useAnswers(machines: Machine[], token: number) {
  const [answers, setAnswers] = useState<Record<string, Answer>>({});
  const seq = useRef<Record<string, number>>({});
  const [refreshing, setRefreshing] = useState(false);
  const load = (fresh = false) =>
    Promise.all(machines.map(async ({ host_id }) => {
      const n = (seq.current[host_id] = (seq.current[host_id] ?? 0) + 1);
      let answer: Answer;
      try {
        answer = { res: await read<CrowdSecResult>("security.crowdsec", { host_id, fresh }) };
      } catch (e) {
        answer = { error: failText(e) };
      }
      if (n === seq.current[host_id]) setAnswers((old) => ({ ...old, [host_id]: answer }));
    }));
  useEffect(() => void load(), [machines.map((m) => m.host_id).join(), token]);
  useVisibleEffect(async () => void (await load()));
  const refresh = () => {
    setRefreshing(true);
    void load(true).finally(() => setRefreshing(false));
  };
  return { answers, load, refresh, refreshing };
}

export function BlockedAddresses({
  machines, without = [], unchecked = [], single = false, token = 0, onChanged, skin,
}: {
  machines: Machine[];
  /** Managed machines without CrowdSec, and ones the check-up knows nothing about. */
  without?: Machine[];
  unchecked?: Machine[];
  /** One machine's own section: no page heading, no machine column. */
  single?: boolean;
  token?: number;
  onChanged?: () => void;
  skin: Skin;
}) {
  const { answers, load, refresh, refreshing } = useAnswers(machines, token);
  const [query, setQuery] = useState("");
  const [found, setFound] = useState<{ ip: string; line: string } | null>(null);
  const [looking, setLooking] = useState(false);
  const [said, setSaid] = useState<Said[]>([]);
  const [busyIp, setBusyIp] = useState("");
  const [all, setAll] = useState(false);
  const [openRow, setOpenRow] = useState(""); // without room for columns, a row shows its buttons once pressed
  const menu = skin.useMenu?.();
  const asked = useRef("");

  const model = buildBlocked(machines, answers, serverNow());
  const checked = Math.min(...Object.values(answers).map((a) => a.res?.checked_at || Infinity));
  const q = query.trim();
  const unlisted = isAddress(q) && ![...model.trying, ...model.blocked, ...model.earlier].some((r) => r.ip.toLowerCase() === q.toLowerCase());
  const trying = model.trying.filter((r) => matches(r, q));
  const blocked = model.blocked.filter((r) => matches(r, q));
  const earlier = model.earlier.filter((r) => matches(r, q));
  const where = (row: Row) => names(row.machines);

  function changed(results: Said[]) {
    setSaid(results);
    void load();
    onChanged?.();
  }
  const block = (row?: Row) =>
    openBlock(skin, {
      servers: machines,
      hostId: row?.machines[0].host_id,
      ip: row?.ip ?? (isAddress(q) ? q : ""),
      every: (row?.machines.length ?? 0) > 1,
      onDone: changed,
    });

  async function unblock(row: Row) {
    const sure = await ask<boolean>(`Unblock ${row.ip}?`, (close) => (
      <>
        <p class={skin.muted}>CrowdSec will stop blocking this address on {where(row)}.</p>
        <div class={skin.actions}>
          <button type="button" class={skin.primary} onClick={() => close(true)}>Unblock</button>
          <button type="button" class={skin.secondary} onClick={() => close()}>Cancel</button>
        </div>
      </>
    ));
    if (!sure) return;
    setBusyIp(row.ip);
    setSaid([]);
    changed(await onEach(row.machines, `Unblocked ${row.ip}`, (m) => call("security.unban", { host_id: m.host_id, ip: row.ip })));
    setBusyIp("");
  }

  async function lookup() {
    const ip = (asked.current = q);
    setLooking(true);
    const got = await Promise.all(machines.map((m) =>
      read<LookupResult>("security.lookup", { host_id: m.host_id, ip }).then(
        (r) => ({ ...r, name: m.name }),
        (e): LookupResult => ({ ...m, ip, blocked: null, decisions: [], error: failText(e) }),
      )));
    if (asked.current !== ip) return;
    setFound({ ip, line: lookupLine(got) });
    setLooking(false);
  }

  /** One address. The middle cells are columns when there is room, and a second line when not. */
  const press = (key: string) => setOpenRow((old) => (old === key ? "" : key));
  const line = (row: Row, cells: ComponentChildren[], acts?: ComponentChildren, remove?: () => void, items: MenuItem[] = []) => (
    <div key={row.ip} class={`blk-row${openRow === row.ip ? " open" : ""}`} role="row" tabIndex={0} data-se-row
      onClick={(e) => (e.target as HTMLElement).closest("button, a, .blk-acts") || getSelection()?.toString() || press(row.ip)}
      onKeyDown={(e) => skin.rowKeys?.(e, { remove })}
      onContextMenu={menu && ((e) => menu.open(e, [...items, { label: "Copy address", run: () => void copyText(row.ip) }], row.ip))}>
      <strong class="blk-ip" role="cell">{row.ip}</strong>
      <span class="blk-meta">
        <span role="cell" class={row.from ? undefined : "blk-none"}>{row.from || "—"}</span>
        <span role="cell" title={row.rule}>{row.words}</span>
        {!single && <span role="cell">{where(row)}</span>}
        {cells.map((c, i) => <span key={i} role="cell">{c}</span>)}
      </span>
      <span class="blk-more" role="cell">
        <button type="button" aria-expanded={openRow === row.ip} aria-label={`What you can do with ${row.ip}`} onClick={() => press(row.ip)}>
          <ChevronDown size={18} aria-hidden="true" />
        </button>
      </span>
      <span class="blk-acts" role="cell">
        {acts}
        <button type="button" class="dk-btn touch-only" onClick={() => void copyText(row.ip)}>Copy address</button>
      </span>
    </div>
  );
  const table = (label: string, head: string[], rows: ComponentChildren) => (
    <div class="blk-table" role="table" aria-label={label} data-se-rows>
      <div class="blk-row blk-th" role="row">
        <span role="columnheader">Address</span>
        <span class="blk-meta">
          {["From", "Why", ...(single ? [] : [machines.length > 1 ? "Machines" : "Machine"]), ...head].map((h) => <span key={h} role="columnheader">{h}</span>)}
        </span>
      </div>
      {rows}
    </div>
  );
  const who = (ip: string) => <skin.Explain kind="sec_ip" subject={ip} label="Who is this?" area="security" />;
  /** The column's heading says "Until"; without columns the word is in the line. */
  const until = (at: number) => {
    const text = untilText(at);
    return text.startsWith("Until ") ? <><span class="blk-word">until </span>{text.slice(6)}</> : text;
  };
  const tries = (n: number) => `${fmtNum(n)} ${n === 1 ? "try" : "tries"}`;

  if (!machines.length) return <p class={skin.muted}>No machine has CrowdSec.</p>;
  return (
    <div class="blk">
      <div class="blk-head">
        <div>
          {!single && <h2>Blocked addresses</h2>}
          <p role="status">{headline(model)}</p>
        </div>
        <button type="button" class={skin.primary} onClick={() => block()}>Block an address</button>
      </div>
      <div class="blk-tools">
        <span class={skin.muted}>{checked < Infinity ? `Checked ${ago(checked)}` : ""}</span>
        <button type="button" class={skin.link} disabled={refreshing} onClick={refresh}>{refreshing ? "Refreshing…" : "Refresh"}</button>
        <form class="blk-find" onSubmit={(e) => (e.preventDefault(), unlisted && void lookup())}>
          <input class={skin.input} type="search" value={query} placeholder="Find an address" aria-label="Find an address" spellcheck={false}
            autoComplete="off" onInput={(e) => (setQuery(e.currentTarget.value), setFound(null), setLooking(false), (asked.current = ""))} />
          {unlisted && <button type="submit" class={skin.btn} disabled={looking}>{looking ? "Asking…" : single ? "Ask this machine" : "Ask every machine"}</button>}
        </form>
      </div>
      {found && (
        <div class="blk-found">
          <p role="status">{found.ip}: {found.line}</p>
          <span class="blk-acts">{who(found.ip)}</span>
        </div>
      )}
      <Results said={said} skin={skin} />

      {trying.length > 0 && (
        <>
          <h3>Still trying, not blocked</h3>
          <p class={skin.muted}>CrowdSec only reports these; it does not block them by itself.</p>
          {table("Still trying, not blocked", ["Tries", "Last seen"], trying.map((r) =>
            line(r, [tries(r.tries), ago(r.at)], (
              <>
                <button type="button" class={skin.btn} onClick={() => block(r)}>Block</button>
                {who(r.ip)}
              </>
            ), undefined, [{ label: "Block", run: () => block(r) }])))}
        </>
      )}

      {blocked.length > 0 && (
        <>
          <h3>Blocked now</h3>
          {table("Blocked now", ["Until"], (all || q ? blocked : blocked.slice(0, 20)).map((r) =>
            line(r, [until(r.until)], (
              <>
                <button type="button" class={skin.btn} disabled={!!busyIp} onClick={() => void unblock(r)}>{busyIp === r.ip ? "Working…" : "Unblock"}</button>
                {who(r.ip)}
              </>
            ), () => void (busyIp || unblock(r)), [{ label: "Unblock", run: () => void unblock(r), danger: true }])))}
          {!all && !q && blocked.length > 20 && <button type="button" class={skin.link} onClick={() => setAll(true)}>Show all {blocked.length}</button>}
        </>
      )}

      {earlier.length > 0 && (
        <details key={q ? "found" : "all"} open={!!q || earlier.length <= 8}>
          <summary>Earlier, last 7 days ({earlier.length})</summary>
          {table("Earlier, last 7 days", ["Tries", "Last seen"], earlier.map((r) => line(r,[tries(r.tries), ago(r.at)])))}
        </details>
      )}
      {q && !trying.length && !blocked.length && !earlier.length && <p class={skin.muted}>Nothing here matches.</p>}

      <h3>{single || machines.length === 1 ? "This machine" : "Machines"}</h3>
      <ul class="blk-machines">
        {model.machines.map((m) => (
          <li key={m.host_id}>
            <strong>{m.name}</strong>
            {m.waiting ? <span class={skin.muted}> reading…</span> : m.error ? <span class={skin.warn}> did not answer: {m.error}</span> : (
              <>
                <span class={m.blocking === false ? skin.warn : "blk-state"}>{m.blocking == null ? "Blocking not known" : m.blocking ? "Blocking" : "Not blocking"}</span>
                <small>{[
                  m.own == null ? "own blocks not reported" : `${fmtNum(m.own)} own block${m.own === 1 ? "" : "s"}`,
                  m.community == null ? "community list not reported" : `${fmtNum(m.community)} on the community list`,
                  m.dropped == null ? "dropped packets not reported" : `${fmtNum(m.dropped)} packets dropped`,
                  `${m.watched} log${m.watched === 1 ? "" : "s"} watched${m.problems ? ` (${m.problems} with a problem)` : ""}`,
                ].join(" · ")}</small>
              </>
            )}
          </li>
        ))}
      </ul>
      <p class={skin.muted}>The community list (attackers other CrowdSec users have seen) is counted, not listed above.</p>
      {without.length > 0 && <p class={skin.muted}>No CrowdSec on {names(without)}.</p>}
      {unchecked.length > 0 && <p class={skin.muted}>Not known yet for {names(unchecked)}.</p>}
      {menu?.node}
    </div>
  );
}
