// Add, edit or duplicate one public DNS record, and confirm deleting records.
// Editing shows Now / New per differing field and sends only what changed, with the record as read
// (without warn) as `before`. A 409 `changed` keeps the window open with the present value as Now, and in
// every field the person did not touch. A 404 means the record was deleted: nothing more can be saved.
import { useRef, useState } from "preact/hooks";
import { ApiFailure, read } from "../../../api";
import { ask } from "../../../modal";
import { errMessage, op } from "../common";
import {
  type CfRecord,
  type CloudflareChangeResult,
  type RecordFormState,
  EDITABLE_TYPES,
  TTL_OPTIONS,
  TYPE_LABELS,
  deleteRisk,
  displayName,
  formStart,
  fullName,
  isProxyType,
  numberOr,
  recordFormValues,
  recordMainValue,
  recordNotes,
  recordWarns,
  ttlLabel,
  withoutWarn,
} from "./data";
import { domainsChanged } from "./use-domains";

type Mode = "create" | "edit" | "duplicate";

export function askDelete(records: CfRecord[], zone: string): Promise<boolean> {
  const title = records.length === 1 ? `Delete ${records[0].name}?` : `Delete ${records.length} records?`;
  return ask<boolean>(title, (close) => <div class="web"><DeleteDialog records={records} zone={zone} close={close} /></div>).then((v) => !!v);
}

function DeleteDialog({ records, zone, close }: { records: CfRecord[]; zone: string; close: (v?: boolean) => void }) {
  const [typed, setTyped] = useState("");
  const single = records.length === 1 ? records[0] : null;
  const warned = records.filter((r) => (r.warn || []).length > 0);
  const needed = warned.length ? (single ? single.name : warned[0].name) : "";
  return (
    <div class="dom-win dom-delete">
      {single ? (
        <>
          <p>
            This deletes the <strong>{single.type}</strong> record for <strong class="mono">{single.name}</strong>{" "}
            (<span class="mono">{recordMainValue(single) || "—"}</span>).
          </p>
          <p class="dom-warn">{deleteRisk(single, zone)}</p>
        </>
      ) : (
        <>
          <p>
            This deletes <strong>{records.length}</strong> public records:{" "}
            <span class="mono">
              {records.slice(0, 4).map((r) => displayName(r, zone)).join(", ")}
              {records.length > 4 ? ` and ${records.length - 4} more` : ""}
            </span>
            .
          </p>
          <p class="dom-warn">Anything using these names may stop finding them.</p>
        </>
      )}
      {needed && (
        <label class="field">
          <span>Type <strong class="mono">{needed}</strong> to confirm</span>
          <input class="mono" autoComplete="off" spellcheck={false} value={typed} onInput={(e) => setTyped(e.currentTarget.value)} />
        </label>
      )}
      <div class="btn-row">
        <button type="button" class="btn secondary" onClick={() => close(false)}>Cancel</button>
        <button type="button" class="btn danger" disabled={!!needed && typed.trim() !== needed} onClick={() => close(true)}>Delete</button>
      </div>
    </div>
  );
}

export function openRecordForm(opts: {
  zone: string;
  mode: Mode;
  record?: CfRecord;
  onSaved: (result: CloudflareChangeResult, message: string) => void | Promise<void>;
}) {
  const title =
    opts.mode === "edit" && opts.record
      ? `Edit ${opts.record.name}`
      : opts.mode === "duplicate" && opts.record
        ? `Duplicate ${opts.record.name}`
        : `Add a record to ${opts.zone}`;
  return ask<void>(title, (close) => <div class="web"><RecordForm {...opts} close={close} /></div>);
}

export function RecordForm({
  zone,
  mode,
  record,
  onSaved,
  close,
}: {
  zone: string;
  mode: Mode;
  record?: CfRecord;
  onSaved: (result: CloudflareChangeResult, message: string) => void | Promise<void>;
  close: (v?: void) => void;
}) {
  const start = formStart(record, zone);
  const [type, setType] = useState(start.type);
  const [name, setName] = useState(start.name);
  const [content, setContent] = useState(start.content);
  const [priority, setPriority] = useState(start.priority);
  const [srvPriority, setSrvPriority] = useState(start.srvPriority);
  const [srvWeight, setSrvWeight] = useState(start.srvWeight);
  const [srvPort, setSrvPort] = useState(start.srvPort);
  const [srvTarget, setSrvTarget] = useState(start.srvTarget);
  const [caaWhat, setCaaWhat] = useState(start.caaWhat);
  const [caaWho, setCaaWho] = useState(start.caaWho);
  const [proxied, setProxied] = useState(start.proxied);
  const [ttl, setTtl] = useState(start.ttl);
  const [comment, setComment] = useState(start.comment);
  const [baseline, setBaseline] = useState<CfRecord | null>(mode === "edit" && record ? record : null);
  const [conflict, setConflict] = useState<CfRecord | null>(null);
  const [gone, setGone] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  // Fields the person changed. They keep their value however often the record changes at Cloudflare.
  const touched = useRef(new Set<keyof RecordFormState>());
  const uType = type.toUpperCase();
  const proxyPage = isProxyType(uType);

  function draftRecord(): Record<string, unknown> {
    const rec: Record<string, unknown> = { type: uType, name: fullName(name, zone) };
    if (uType === "SRV") {
      rec.data = {
        priority: numberOr(srvPriority, 0),
        weight: numberOr(srvWeight, 0),
        port: numberOr(srvPort, 0),
        target: srvTarget.trim(),
      };
    } else if (uType === "CAA") {
      const flags = Number((baseline ?? record)?.data?.flags);
      rec.data = { flags: Number.isFinite(flags) ? flags : 0, tag: caaWhat.trim(), value: caaWho.trim() };
    } else {
      rec.content = content.trim();
      if (uType === "MX") rec.priority = numberOr(priority, 0);
    }
    if (proxyPage) rec.proxied = proxied;
    rec.ttl = proxyPage && proxied ? 1 : numberOr(ttl, 1);
    rec.comment = comment.trim();
    return rec;
  }

  function updateFields(base: CfRecord): Record<string, unknown> {
    const draft = draftRecord();
    const out: Record<string, unknown> = {};
    const baseType = base.type.toUpperCase();
    if (uType !== baseType) out.type = uType;
    const newName = String(draft.name);
    if (newName !== String(base.name || "").toLowerCase().replace(/\.$/, "")) out.name = newName;
    if (uType === "SRV" || uType === "CAA") {
      // Value by value: the order of the keys says nothing.
      const data = draft.data as Record<string, unknown>;
      if (Object.entries(data).some(([k, v]) => String(base.data?.[k] ?? "") !== String(v))) out.data = data;
    } else {
      if (String(draft.content ?? "") !== String(base.content ?? "")) out.content = draft.content;
      if (base.data != null) out.data = null;
    }
    if (uType === "MX") {
      if (numberOr(priority, 0) !== base.priority) out.priority = numberOr(priority, 0);
    } else if (baseType === "MX" && base.priority != null) {
      out.priority = null;
    }
    const newProxied = proxyPage && proxied;
    if (newProxied !== !!base.proxied) out.proxied = newProxied;
    const newTtl = proxyPage && proxied ? 1 : numberOr(ttl, 1);
    if (newTtl !== base.ttl) out.ttl = newTtl;
    if (comment.trim() !== (base.comment ?? "")) out.comment = comment.trim();
    return out;
  }

  /** Takes the present value into every field the person did not touch. */
  function takePresent(before: CfRecord, present: CfRecord) {
    const was = formStart(before, zone);
    const now = formStart(present, zone);
    const merge = <K extends keyof RecordFormState>(key: K, value: RecordFormState[K], set: (v: RecordFormState[K]) => void) => {
      if (value !== was[key]) touched.current.add(key);
      if (!touched.current.has(key)) set(now[key]);
    };
    merge("type", type, setType);
    merge("name", name, setName);
    merge("content", content, setContent);
    merge("priority", priority, setPriority);
    merge("srvPriority", srvPriority, setSrvPriority);
    merge("srvWeight", srvWeight, setSrvWeight);
    merge("srvPort", srvPort, setSrvPort);
    merge("srvTarget", srvTarget, setSrvTarget);
    merge("caaWhat", caaWhat, setCaaWhat);
    merge("caaWho", caaWho, setCaaWho);
    merge("proxied", proxied, setProxied);
    merge("ttl", ttl, setTtl);
    merge("comment", comment, setComment);
  }

  /** What Save would send over `base`, in words. */
  function sendWords(base: CfRecord): string {
    const values = Object.entries(formValues()).map(([label, v]) => `${label} ${v}`);
    const said = Object.entries(updateFields(base)).flatMap(([key, value]) => {
      if (value === null) return []; // only clears what the old type had
      if (key === "data") return values;
      if (key === "content") return values.slice(0, 1);
      if (key === "proxied") return [`Traffic ${value ? "Proxied" : "DNS only"}`];
      if (key === "ttl") return [`TTL ${ttlLabel(Number(value))}`];
      if (key === "comment") return [value ? `Note “${value}”` : "an empty Note"];
      return [`${key === "type" ? "Type" : key === "name" ? "Name" : "Priority"} ${value}`];
    });
    return said.length
      ? `Save will now send only: ${said.join(", ")}. Everything else stays as it is at Cloudflare.`
      : "The form now holds the present values, so Save has nothing to send.";
  }

  function formValues(): Record<string, string> {
    if (uType === "SRV") return { Priority: srvPriority, Weight: srvWeight, Port: srvPort, Target: srvTarget };
    if (uType === "CAA") return { What: caaWhat, Who: caaWho };
    if (uType === "MX") return { "Mail server": content, Priority: priority };
    if (uType === "A" || uType === "AAAA") return { Address: content };
    if (uType === "TXT") return { Text: content };
    return { "Points to": content };
  }

  function diffRows(base: CfRecord): { label: string; now: string; next: string }[] {
    const rows: { label: string; now: string; next: string }[] = [];
    const baseType = base.type.toUpperCase();
    if (baseType !== uType) rows.push({ label: "Type", now: baseType, next: uType });
    const oldName = String(base.name || "").toLowerCase().replace(/\.$/, "");
    const nextName = fullName(name, zone);
    if (oldName !== nextName) rows.push({ label: "Name", now: oldName, next: nextName });
    const oldVals = recordFormValues(base);
    const newVals = formValues();
    for (const label of new Set([...Object.keys(oldVals), ...Object.keys(newVals)])) {
      const a = oldVals[label] ?? "";
      const b = newVals[label] ?? "";
      if (a !== b) rows.push({ label, now: a || "—", next: b || "—" });
    }
    if (isProxyType(baseType) || proxyPage) {
      const a = isProxyType(baseType) ? (base.proxied ? "Proxied" : "DNS only") : "—";
      const b = proxyPage ? (proxied ? "Proxied" : "DNS only") : "—";
      if (a !== b) rows.push({ label: "Traffic", now: a, next: b });
    }
    const oldTtl = ttlLabel(base.ttl);
    const newTtl = ttlLabel(proxyPage && proxied ? 1 : numberOr(ttl, 1));
    if (oldTtl !== newTtl) rows.push({ label: "TTL", now: oldTtl, next: newTtl });
    const newNote = comment.trim();
    if ((base.comment ?? "") !== newNote) rows.push({ label: "Note", now: base.comment || "—", next: newNote || "—" });
    return rows;
  }

  async function submit(e: Event) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setConflict(null);
    try {
      const draft = draftRecord();
      const fqdn = String(draft.name);
      if (!fqdn) throw new Error("Give the record a name.");
      let change: Record<string, unknown>;
      if (mode === "edit" && baseline) {
        const fields = updateFields(baseline);
        if (!Object.keys(fields).length) {
          setError("Nothing is different, so nothing was sent.");
          return;
        }
        change = { do: "update", id: baseline.id, before: withoutWarn(baseline), record: fields };
      } else {
        if (!draft.comment) delete draft.comment;
        change = { do: "create", record: draft };
      }
      const result = await op<CloudflareChangeResult>("cloudflare.change", { zone, changes: [change] });
      await onSaved(result, mode === "edit" ? `Saved ${fqdn}.` : `Added ${fqdn}.`);
      close();
    } catch (x) {
      if (x instanceof ApiFailure && x.status === 409 && x.error.code === "changed") {
        const present = (x.error as { record?: CfRecord }).record;
        if (present) {
          if (baseline) takePresent(baseline, present);
          setBaseline(present);
          setConflict(present);
          return;
        }
      }
      if (mode === "edit" && x instanceof ApiFailure && x.status === 404 && x.error.code === "not_found") {
        setGone(x.message);
        // The list behind this window still shows it: read past the cache, then have it read again.
        void read("cloudflare.records", { zone, fresh: true }).then(domainsChanged, () => undefined);
        return;
      }
      setError(errMessage(x));
    } finally {
      setBusy(false);
    }
  }

  function changeType(next: string) {
    setType(next);
    if (!isProxyType(next)) setProxied(false);
    if (next === "MX" && !priority) setPriority("10");
    if (next === "CAA" && !caaWho) setCaaWho(content);
    if (next === "SRV" && !srvTarget) setSrvTarget(content);
  }

  const diffs = baseline ? diffRows(baseline) : [];
  const warns = baseline?.warn ?? [];
  const ttlChoices = TTL_OPTIONS.some(([v]) => String(v) === ttl)
    ? TTL_OPTIONS
    : [...TTL_OPTIONS, [numberOr(ttl, 1), `${ttl} seconds`] as [number, string]];

  return (
    <div class="dom-win dom-recform">
      <form class="net-form" onSubmit={submit} autoComplete="off">
        <label class="field">
          <span>Type</span>
          <select value={type} onChange={(e) => changeType(e.currentTarget.value)}>
            {EDITABLE_TYPES.map((t) => <option key={t} value={t}>{TYPE_LABELS[t] || t}</option>)}
          </select>
        </label>
        <label class="field">
          <span>Name</span>
          <input value={name} autoCapitalize="none" autoComplete="off" spellcheck={false} placeholder={`www or @ for ${zone}`} onInput={(e) => setName(e.currentTarget.value)} />
          <small class="muted">Inside {zone}. Leave blank or @ for the domain itself.</small>
        </label>
        {(uType === "A" || uType === "AAAA") && (
          <label class="field">
            <span>Address</span>
            <input required class="mono" spellcheck={false} autoComplete="off" value={content} placeholder={uType === "A" ? "203.0.113.20" : "2001:db8::1"} onInput={(e) => setContent(e.currentTarget.value)} />
          </label>
        )}
        {(uType === "CNAME" || uType === "NS") && (
          <label class="field">
            <span>Points to</span>
            <input required class="mono" spellcheck={false} autoComplete="off" value={content} onInput={(e) => setContent(e.currentTarget.value)} />
          </label>
        )}
        {uType === "MX" && (
          <div class="form-grid">
            <label class="field"><span>Mail server</span><input required class="mono" spellcheck={false} autoComplete="off" value={content} onInput={(e) => setContent(e.currentTarget.value)} /></label>
            <label class="field"><span>Priority</span><input required type="number" min={0} max={65535} value={priority} onInput={(e) => setPriority(e.currentTarget.value)} /></label>
          </div>
        )}
        {uType === "TXT" && (
          <label class="field">
            <span>Text</span>
            <textarea rows={3} maxLength={2048} value={content} onInput={(e) => setContent(e.currentTarget.value)} />
          </label>
        )}
        {uType === "SRV" && (
          <div class="form-grid">
            <label class="field"><span>Priority</span><input required type="number" min={0} max={65535} value={srvPriority} onInput={(e) => setSrvPriority(e.currentTarget.value)} /></label>
            <label class="field"><span>Weight</span><input required type="number" min={0} max={65535} value={srvWeight} onInput={(e) => setSrvWeight(e.currentTarget.value)} /></label>
            <label class="field"><span>Port</span><input required type="number" min={0} max={65535} value={srvPort} onInput={(e) => setSrvPort(e.currentTarget.value)} /></label>
            <label class="field wide"><span>Target</span><input required class="mono" spellcheck={false} autoComplete="off" value={srvTarget} onInput={(e) => setSrvTarget(e.currentTarget.value)} /></label>
          </div>
        )}
        {uType === "CAA" && (
          <div class="form-grid">
            <label class="field"><span>What</span><input required value={caaWhat} autoComplete="off" placeholder="issue" onInput={(e) => setCaaWhat(e.currentTarget.value)} /></label>
            <label class="field"><span>Who</span><input required class="mono" spellcheck={false} autoComplete="off" value={caaWho} placeholder="letsencrypt.org" onInput={(e) => setCaaWho(e.currentTarget.value)} /></label>
          </div>
        )}
        {proxyPage && (
          <label class="field">
            <span>Traffic</span>
            <select value={proxied ? "proxied" : "dns"} onChange={(e) => { const on = e.currentTarget.value === "proxied"; setProxied(on); if (on) setTtl("1"); }}>
              <option value="dns">DNS only</option>
              <option value="proxied">Proxied</option>
            </select>
            <small class="muted">Proxied: visitors reach Cloudflare first and your address stays hidden. Not for VPN or SSH.</small>
          </label>
        )}
        <details class="more">
          <summary>More options</summary>
          <div class="net-form dom-morebox">
            <label class="field">
              <span>TTL</span>
              <select disabled={proxyPage && proxied} value={proxyPage && proxied ? "1" : ttl} onChange={(e) => setTtl(e.currentTarget.value)}>
                {ttlChoices.map(([v, l]) => <option key={v} value={String(v)}>{l}</option>)}
              </select>
              {proxyPage && proxied && <small class="muted">Proxied records use Auto.</small>}
            </label>
            <label class="field">
              <span>Note (optional)</span>
              <input maxLength={100} value={comment} autoComplete="off" onInput={(e) => setComment(e.currentTarget.value)} />
            </label>
          </div>
        </details>
        {warns.length > 0 && (
          <div class="dom-warn" role="note">
            <strong>This record matters.</strong> {baseline ? recordWarns(baseline).join(" · ") : ""}.
            {warns.includes("opsdesk") && proxied && !baseline?.proxied && " Proxied would cut your VPN devices off from it."}
          </div>
        )}
        {!gone && baseline && diffs.length > 0 && (
          <div class="dom-diff" aria-label="What will change">
            {diffs.map((d) => (
              <div class="dom-diff-row" key={d.label}>
                <span class="dom-diff-k">{d.label}</span>
                <span><small>Now</small><b class="mono">{d.now}</b></span>
                <span><small>New</small><b class="mono">{d.next}</b></span>
              </div>
            ))}
          </div>
        )}
        {!gone && conflict && baseline && (
          <div class="dom-conflict" role="alert">
            <strong>This record was changed at Cloudflare in the meantime</strong>
            <p class="muted">Fields you did not change now hold the present values. {sendWords(baseline)}</p>
            <dl class="dom-present">
              <div><dt>Type</dt><dd>{conflict.type}</dd></div>
              <div><dt>Name</dt><dd class="mono">{displayName(conflict, zone)}</dd></div>
              <div><dt>Value</dt><dd class="mono">{recordMainValue(conflict)}</dd></div>
              <div><dt>Traffic</dt><dd>{conflict.proxied ? "Proxied" : isProxyType(conflict.type) ? "DNS only" : "—"}</dd></div>
              {recordNotes(conflict).map((n) => <div key={n}><dt>Note</dt><dd>{n}</dd></div>)}
              <div><dt>TTL</dt><dd>{ttlLabel(conflict.ttl)}</dd></div>
            </dl>
          </div>
        )}
        {gone && <p class="error" role="alert">{gone} Nothing was saved, and Save cannot send anything.</p>}
        {error && <p class="error" role="alert">{error}</p>}
        <div class="btn-row">
          <button type="button" class="btn secondary" disabled={busy} onClick={() => close()}>Cancel</button>
          <button type="submit" class="btn" disabled={busy || !!gone}>{busy ? "Saving…" : mode === "edit" ? "Save public record" : "Add public record"}</button>
        </div>
      </form>
    </div>
  );
}
