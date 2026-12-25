// One guest's firewall: plain rule sentences, dynamic options and the address lists that rules use.
import "./firewall.css";
import { useEffect, useState } from "preact/hooks";
import { call, read } from "../../api";
import { ask } from "../../modal";
import { failText } from "../../crash";
import { Check, Field, Status, sure } from "./bits";
import { SchemaForm, checkValues, useSchema, type Field as FormField, type Values } from "./form";

type Rule = Record<string, string | number | boolean>;
type Alias = Record<string, string | number | boolean>;
type IpSetEntry = Record<string, string | number | boolean>;
type IpSet = Record<string, string | number | boolean> & { entries?: IpSetEntry[] };
type FirewallData = {
  options?: Record<string, string | number | boolean>;
  rules?: Rule[];
  aliases?: Alias[];
  ipsets?: IpSet[];
  log?: string[] | { lines?: string[] };
};

type GuestFirewallProps = {
  hostId: string;
  node: string;
  kind: "lxc" | "qemu";
  vmid: number;
  name: string;
};

function fieldDefault(field: FormField): string | number | boolean {
  if (typeof field.default === "string" || typeof field.default === "number" || typeof field.default === "boolean") return field.default;
  return field.type === "boolean" ? false : "";
}

function actionFields(schema: { actions: { id: string; params: FormField[] }[] } | null, id: string): FormField[] {
  return schema?.actions.find((a) => a.id === id)?.params || [];
}

function initialValues(fields: FormField[], current: Record<string, unknown> = {}): Values {
  const out: Values = {};
  for (const field of fields) {
    const present = current[field.key];
    if (!field.locked) out[field.key] = typeof present === "string" || typeof present === "number" || typeof present === "boolean"
      ? present
      : fieldDefault(field);
  }
  return out;
}

function text(row: Record<string, unknown> | undefined, keys: string[], fallback = ""): string {
  for (const key of keys) {
    const value = row?.[key];
    if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return String(value);
  }
  return fallback;
}

function enabled(row: Record<string, unknown> | undefined): boolean {
  const value = text(row, ["enable", "firewall"], "0");
  return value !== "0" && value !== "false" && value !== "off" && value !== "no";
}

function ruleEnabled(row: Record<string, unknown> | undefined): boolean {
  const value = text(row, ["enable"], "1");
  return value !== "0" && value !== "false" && value !== "off" && value !== "no";
}

function ruleSentence(rule: Rule): string {
  const direction = text(rule, ["type"], "in");
  const action = text(rule, ["action"], "ACCEPT");
  const proto = text(rule, ["proto"]);
  const source = text(rule, ["source"]);
  const dest = text(rule, ["dest"]);
  const dport = text(rule, ["dport"]);
  const sport = text(rule, ["sport"]);
  const iface = text(rule, ["iface"]);
  const macro = text(rule, ["macro"]);
  const comment = text(rule, ["comment"]);
  const inOut = direction === "out" ? "outgoing" : direction === "group" ? "group" : "incoming";
  const verb = /drop/i.test(action) ? "Drop" : /reject/i.test(action) ? "Reject" : "Allow";
  if (direction === "group") return `Use security group ${action || "named in the rule"}${comment ? ` — ${comment}` : ""}${!ruleEnabled(rule) ? " (off)" : ""}`;
  if (macro) {
    let macroSentence = `${verb} ${inOut} ${macro}`;
    if (source) macroSentence += ` from ${source}`;
    if (dest) macroSentence += ` to ${dest}`;
    if (iface) macroSentence += ` on ${iface}`;
    if (!ruleEnabled(rule)) macroSentence += " (off)";
    if (comment) macroSentence += ` — ${comment}`;
    return macroSentence;
  }
  let sentence = `${verb} ${inOut}`;
  if (proto) sentence += ` ${proto.toUpperCase()}`;
  if (dport) sentence += ` port ${dport}`;
  else if (sport) sentence += ` traffic from port ${sport}`;
  if (source) sentence += ` from ${source}`;
  if (dest) sentence += ` to ${dest}`;
  if (iface) sentence += ` on ${iface}`;
  if (!ruleEnabled(rule)) sentence += " (off)";
  if (comment) sentence += ` — ${comment}`;
  return sentence;
}

function blocksAllIncoming(values: Record<string, unknown>): boolean {
  const direction = text(values, ["type"], "in");
  const action = text(values, ["action"], "");
  const source = text(values, ["source"]);
  const dest = text(values, ["dest"]);
  const dport = text(values, ["dport"]);
  const sport = text(values, ["sport"]);
  const proto = text(values, ["proto"]);
  const iface = text(values, ["iface"]);
  const macro = text(values, ["macro"]);
  return direction === "in" && (/drop|reject/i.test(action)) && !source && !dest && !dport && !sport && !proto && !iface && !macro;
}

function ownRuleSignature(rule: Rule): string {
  const keys = ["type", "action", "enable", "proto", "dport", "sport", "source", "dest", "iface", "macro", "log", "comment", "pos"];
  return JSON.stringify(keys.map((key) => (key in rule ? rule[key] : null)));
}

function ruleAt(rules: Rule[], pos: number): Rule | undefined {
  return rules.find((rule) => Number(rule.pos ?? -1) === pos) || rules[pos];
}

function staleRuleSentence(pos: number): string {
  return `The rule at position ${pos + 1} changed while you were looking at it. Read the firewall again and try again.`;
}

function hasIncomingAllow(rules: Rule[]): boolean {
  return rules.some((rule) =>
    text(rule, ["type"], "in") === "in"
    && /accept|allow/i.test(text(rule, ["action"], ""))
    && ruleEnabled(rule)
  );
}

/** What differs from before: {set, remove}. Both sides start from the same filled-in form. */
function changed(before: Record<string, unknown>, after: Record<string, unknown>): { set: Record<string, unknown>; remove: string[] } {
  const set: Record<string, unknown> = {};
  const remove: string[] = [];
  for (const [key, value] of Object.entries(after)) {
    if (String(before[key] ?? "") === String(value ?? "")) continue;
    if (value === "" || value === undefined || value === null) remove.push(key);
    else set[key] = value;
  }
  return { set, remove };
}

const RULE_KEYS = ["type", "action", "enable", "proto", "dport", "sport", "source", "dest", "iface", "macro", "log", "comment"];
function ruleParams(values: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const key of RULE_KEYS) out[key] = key === "enable" ? (values.enable ? 1 : 0) : values[key] ?? "";
  return out;
}

async function performAction(
  props: GuestFirewallProps,
  action: string,
  params: Record<string, unknown>,
  confirm = "",
) {
  return call<unknown>("proxmox.action", {
    host_id: props.hostId,
    node: props.node,
    kind: props.kind,
    vmid: props.vmid,
    action,
    params,
    confirm,
  });
}

function OptionsForm({ p, data, reload }: { p: GuestFirewallProps; data: FirewallData; reload: () => void }) {
  const schema = useSchema(p.hostId, p.kind);
  const fields = actionFields(schema.schema, "firewall_options");
  const [values, setValues] = useState<Values>({});
  const [enable, setEnable] = useState(enabled(data.options));
  const [inputPolicy, setInputPolicy] = useState(text(data.options, ["policy_in"], "DROP"));
  const [outputPolicy, setOutputPolicy] = useState(text(data.options, ["policy_out"], "ACCEPT"));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");

  useEffect(() => {
    setEnable(enabled(data.options));
    setInputPolicy(text(data.options, ["policy_in"], "DROP"));
    setOutputPolicy(text(data.options, ["policy_out"], "ACCEPT"));
    setValues(initialValues(fields.filter((field) => !["enable", "policy_in", "policy_out"].includes(field.key)), data.options));
  }, [schema.schema, data.options]);

  const extraFields = fields.filter((field) => !["enable", "policy_in", "policy_out"].includes(field.key));
  const errors = checkValues(extraFields, values);

  async function save(e: Event) {
    e.preventDefault();
    const oldEnable = enabled(data.options);
    const oldInput = text(data.options, ["policy_in"], "DROP");
    const oldOutput = text(data.options, ["policy_out"], "ACCEPT");
    const turnsOn = enable && !oldEnable;
    const blocksIncoming = enable && (inputPolicy === "DROP" || inputPolicy === "REJECT");
    const policyBlocks = oldInput !== inputPolicy && (inputPolicy === "DROP" || inputPolicy === "REJECT");
    if (blocksIncoming && (turnsOn || policyBlocks)) {
      if (!turnsOn || !hasIncomingAllow(Array.isArray(data.rules) ? data.rules : [])) {
        const ok = await sure(
          "Block incoming traffic?",
          `Nothing will be able to connect to ${p.name}, OpsDesk and SSH included, until a rule allows it.`,
          "Use this policy",
          true,
        );
        if (!ok) return;
      }
    }
    setBusy(true);
    setError("");
    setNote("");
    try {
      const params: Record<string, unknown> = {};
      if (enable !== oldEnable) params.enable = enable;
      if (inputPolicy !== oldInput) params.policy_in = inputPolicy;
      if (outputPolicy !== oldOutput) params.policy_out = outputPolicy;
      const more = changed(initialValues(extraFields, data.options), values);
      Object.assign(params, more.set, more.remove.length ? { remove: more.remove } : {});
      if (!Object.keys(params).length) {
        setNote("Nothing has changed.");
        return;
      }
      await performAction(p, "firewall_options", params);
      reload();
    } catch (e) {
      setError(failText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form class="px-form px-fw-options" onSubmit={(e) => void save(e)}>
      <Check checked={enable} onChange={setEnable}>Firewall on for this guest</Check>
      <div class="px-formgrid">
          <Field label="Incoming policy">
            <select value={inputPolicy} onChange={(e) => setInputPolicy(e.currentTarget.value)}>
              <option value="DROP">Drop other incoming traffic</option>
              <option value="REJECT">Reject other incoming traffic</option>
              <option value="ACCEPT">Allow other incoming traffic</option>
            </select>
          </Field>
          <Field label="Outgoing policy">
            <select value={outputPolicy} onChange={(e) => setOutputPolicy(e.currentTarget.value)}>
              <option value="DROP">Drop other outgoing traffic</option>
              <option value="REJECT">Reject other outgoing traffic</option>
              <option value="ACCEPT">Allow other outgoing traffic</option>
            </select>
          </Field>
      </div>
      {extraFields.length > 0 && (
        <details class="px-more">
          <summary>More options</summary>
          <SchemaForm fields={extraFields} values={values} onChange={setValues} choices={null} errors={errors} disabled={busy} />
        </details>
      )}
      {schema.error && <p class="dk-err" role="alert">{schema.error}</p>}
      <Status error={error} note={note} />
      <div class="px-actions">
        <button type="submit" class="dk-btn primary" disabled={busy || Object.keys(errors).length > 0}>
          {busy ? "Saving…" : "Save options"}
        </button>
      </div>
    </form>
  );
}

function ruleForm(rule: Rule | undefined): Values {
  return {
    type: text(rule, ["type"], "in"),
    action: text(rule, ["action"], "ACCEPT"),
    proto: text(rule, ["proto"]),
    dport: text(rule, ["dport"]),
    sport: text(rule, ["sport"]),
    source: text(rule, ["source"]),
    dest: text(rule, ["dest"]),
    iface: text(rule, ["iface"]),
    macro: text(rule, ["macro"]),
    enable: rule ? ruleEnabled(rule) : true,
    log: text(rule, ["log"], ""),
    comment: text(rule, ["comment"]),
  };
}

function RuleForm({ p, rule, pos, close, reload, onSaved }: {
  p: GuestFirewallProps; rule?: Rule; pos: number; close: () => void; reload: () => void; onSaved: (msg: string) => void;
}) {
  const [values, setValues] = useState<Values>(() => ruleForm(rule));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");


  async function save(e: Event) {
    e.preventDefault();
    const plain = { ...values };
    if (blocksAllIncoming(plain)) {
      const ok = await sure(
        "Block all incoming traffic?",
        `Nothing will be able to connect to ${p.name}, OpsDesk and SSH included, until a rule allows it.`,
        "Use this rule",
        true,
      );
      if (!ok) return;
    }
    setBusy(true);
    setError("");
    try {
      let params: Record<string, unknown>;
      if (rule) {
        const oldPos = Number(rule.pos ?? pos);
        const fresh = await read<FirewallData>("proxmox.firewall", { host_id: p.hostId, node: p.node, kind: p.kind, vmid: p.vmid });
        const freshRules = Array.isArray(fresh.rules) ? fresh.rules : [];
        const freshRule = ruleAt(freshRules, oldPos);
        if (!freshRule || ownRuleSignature(freshRule) !== ownRuleSignature(rule)) {
          setError(staleRuleSentence(oldPos));
          reload();
          setBusy(false);
          return;
        }
        const nextEnable = typeof plain.enable === "boolean"
          ? plain.enable
          : plain.enable !== "0" && plain.enable !== "false";
        const nextAction = text(plain as Record<string, unknown>, ["action"], text(freshRule, ["action"], ""));
        const turnsOffIncomingAllow = enabled(fresh.options)
          && ruleEnabled(freshRule)
          && /accept|allow/i.test(text(freshRule, ["action"], ""))
          && text(freshRule, ["type"], "in") === "in"
          && (!nextEnable || !/accept|allow/i.test(nextAction));
        if (turnsOffIncomingAllow) {
          const othersAllow = freshRules.some((row) => row !== freshRule
            && text(row, ["type"], "in") === "in"
            && /accept|allow/i.test(text(row, ["action"], ""))
            && ruleEnabled(row));
          if (!othersAllow) {
            const ok = await sure(
              "Block incoming traffic?",
              `Nothing will be able to connect to ${p.name}, OpsDesk and SSH included, until a rule allows it.`,
              "Switch it off",
              true,
            );
            if (!ok) {
              setBusy(false);
              return;
            }
          }
        }
        const diff = changed(ruleParams(ruleForm(rule)), ruleParams(plain));
        if (!Object.keys(diff.set).length && !diff.remove.length) return close();
        params = { ...diff.set, pos: oldPos, ...(diff.remove.length ? { remove: diff.remove } : {}) };
      } else {
        params = { ...changed({}, ruleParams(plain)).set, pos };
      }
      await performAction(p, rule ? "firewall_rule_change" : "firewall_rule_add", params);
      close();
      onSaved(rule ? "Firewall rule changed." : "Firewall rule added.");
    } catch (e) {
      setError(failText(e));
      setBusy(false);
    }
  }

  return (
    <form class="dk-form" onSubmit={(e) => void save(e)}>
        <div class="px-formgrid">
          <Field label="Direction">
            <select value={String(values.type || "in")} onChange={(e) => setValues({ ...values, type: e.currentTarget.value })}>
              <option value="in">Incoming</option>
              <option value="out">Outgoing</option>
              <option value="group">Security group</option>
            </select>
          </Field>
          {values.type === "group" ? (
            <Field label="Security group">
              <input value={String(values.action || "")} onInput={(e) => setValues({ ...values, action: e.currentTarget.value })} placeholder="Name of the group" />
            </Field>
          ) : (
            <Field label="Action">
              <select value={String(values.action || "ACCEPT")} onChange={(e) => setValues({ ...values, action: e.currentTarget.value })}>
                <option value="ACCEPT">Allow</option>
                <option value="DROP">Drop</option>
                <option value="REJECT">Reject</option>
              </select>
            </Field>
          )}
          <Field label="Protocol">
            <select value={String(values.proto || "")} onChange={(e) => setValues({ ...values, proto: e.currentTarget.value })}>
              <option value="">Any</option>
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
              <option value="icmp">ICMP</option>
            </select>
          </Field>
          <Field label="Port"><input value={String(values.dport || "")} onInput={(e) => setValues({ ...values, dport: e.currentTarget.value })} placeholder="22" /></Field>
          <Field label="Source port"><input value={String(values.sport || "")} onInput={(e) => setValues({ ...values, sport: e.currentTarget.value })} placeholder="Any" /></Field>
          <Field label="From"><input value={String(values.source || "")} onInput={(e) => setValues({ ...values, source: e.currentTarget.value })} placeholder="Any address or alias" /></Field>
          <Field label="To"><input value={String(values.dest || "")} onInput={(e) => setValues({ ...values, dest: e.currentTarget.value })} placeholder="Any address or alias" /></Field>
          <Field label="Network card"><input value={String(values.iface || "")} onInput={(e) => setValues({ ...values, iface: e.currentTarget.value })} placeholder="net0" /></Field>
          <Field label="Common service">
            <input value={String(values.macro || "")} onInput={(e) => setValues({ ...values, macro: e.currentTarget.value })} placeholder="SSH, HTTPS or leave blank" />
          </Field>
          <Field label="Note"><input value={String(values.comment || "")} onInput={(e) => setValues({ ...values, comment: e.currentTarget.value })} /></Field>
        </div>
        <Check checked={Boolean(values.enable)} onChange={(on) => setValues({ ...values, enable: on })}>Rule is on</Check>
      <Status error={error} note="" />
      <div class="dk-actions">
        <button type="submit" class="dk-btn primary" disabled={busy}>
          {busy ? "Saving…" : rule ? "Change rule" : "Add rule"}
        </button>
        <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

function openRule(p: GuestFirewallProps, rule: Rule | undefined, pos: number, reload: () => void, onSaved: (msg: string) => void) {
  void ask<void>(rule ? "Change firewall rule" : "Add firewall rule", (close) => (
    <RuleForm p={p} rule={rule} pos={pos} close={() => close()} reload={reload} onSaved={onSaved} />
  ), true);
}

function NameForm({ p, action, current, title, close, reload }: {
  p: GuestFirewallProps;
  action: "alias" | "ipset";
  current?: Record<string, unknown>;
  title: string;
  close: () => void;
  reload: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [name, setName] = useState(text(current, ["name", "id"], ""));
  const [cidr, setCidr] = useState(text(current, ["cidr", "address", "network"], ""));
  const [comment, setComment] = useState(text(current, ["comment"], ""));

  async function save(e: Event) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const params: Record<string, unknown> = action === "alias"
          ? { name, ...(cidr.trim() ? { cidr: cidr.trim() } : {}), ...(comment.trim() ? { comment: comment.trim() } : {}) }
          : { name, ...(comment.trim() ? { comment: comment.trim() } : {}) };
      await performAction(p, current
        ? (action === "alias" ? "firewall_alias_change" : "firewall_ipset_add")
        : (action === "alias" ? "firewall_alias_add" : "firewall_ipset_add"), params);
      close();
      reload();
    } catch (e) {
      setError(failText(e));
      setBusy(false);
    }
  }

  return (
    <form class="dk-form" onSubmit={(e) => void save(e)}>
          <Field label="Name"><input value={name} onInput={(e) => setName(e.currentTarget.value)} required readOnly={Boolean(current)} /></Field>
          {action === "alias" && <Field label="Address or network"><input value={cidr} onInput={(e) => setCidr(e.currentTarget.value)} required placeholder="10.0.0.0/8" /></Field>}
          <Field label="Comment"><input value={comment} onInput={(e) => setComment(e.currentTarget.value)} /></Field>
      <Status error={error} note="" />
      <div class="dk-actions">
        <button type="submit" class="dk-btn primary" disabled={busy || !name.trim() || (action === "alias" && !cidr.trim())}>
          {busy ? "Saving…" : title}
        </button>
        <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

function openName(p: GuestFirewallProps, action: "alias" | "ipset", current: Record<string, unknown> | undefined, reload: () => void) {
  const title = action === "alias" ? (current ? "Change address name" : "Add address name") : "Add address group";
  void ask<void>(title, (close) => (
    <NameForm p={p} action={action} current={current} title={title} close={() => close()} reload={reload} />
  ), true);
}

function EntryForm({ p, ipset, close, reload }: {
  p: GuestFirewallProps; ipset: string; close: () => void; reload: () => void;
}) {
  const [address, setAddress] = useState("");
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function save(e: Event) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await performAction(p, "firewall_ipset_entry_add", { name: ipset, cidr: address, ...(comment.trim() ? { comment: comment.trim() } : {}) });
      close();
      reload();
    } catch (e) {
      setError(failText(e));
      setBusy(false);
    }
  }

  return (
    <form class="dk-form" onSubmit={(e) => void save(e)}>
          <Field label="Address or network"><input value={address} onInput={(e) => setAddress(e.currentTarget.value)} required placeholder="10.0.0.25" /></Field>
          <Field label="Comment"><input value={comment} onInput={(e) => setComment(e.currentTarget.value)} /></Field>
      <Status error={error} note="" />
      <div class="dk-actions">
        <button type="submit" class="dk-btn primary" disabled={busy || !address.trim()}>
          {busy ? "Adding…" : "Add address"}
        </button>
        <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function GuestFirewall(p: GuestFirewallProps) {
  const [data, setData] = useState<FirewallData | null>(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [loading, setLoading] = useState(true);
  const [actionBusy, setActionBusy] = useState(false);

  async function reload(message?: string) {
    setLoading(true);
    setError("");
    if (message !== undefined) setNote(message);
    try {
      const r = await read<FirewallData>("proxmox.firewall", { host_id: p.hostId, node: p.node, kind: p.kind, vmid: p.vmid });
      setData(r);
    } catch (e) {
      setError(failText(e));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    setNote("");
    void reload();
  }, [p.hostId, p.node, p.kind, p.vmid]);

  useEffect(() => {
    if (error) setNote("");
  }, [error]);

  const rules = Array.isArray(data?.rules) ? data.rules : [];
  const aliases = Array.isArray(data?.aliases) ? data.aliases : [];
  const ipsets = Array.isArray(data?.ipsets) ? data.ipsets : [];
  const log = Array.isArray(data?.log) ? data.log : data?.log?.lines || [];
  const guestOff = !!data && !enabled(data.options);

  const [cardOff, setCardOff] = useState(false);
  useEffect(() => {
    read<{ parts: Record<string, Record<string, string>> }>("proxmox.config", { host_id: p.hostId, node: p.node, kind: p.kind, vmid: p.vmid }).then(
      (r) => setCardOff(Object.entries(r.parts).some(([key, part]) => /^net\d+$/.test(key) && String(part.firewall ?? "0") !== "1")),
      () => setCardOff(false), // only a hint
    );
  }, [p.hostId, p.node, p.kind, p.vmid]);

  async function removeRule(rule: Rule) {
    if (actionBusy) return;
    setActionBusy(true);
    setError("");
    try {
      const pos = Number(rule.pos ?? 0);
      const fresh = await read<FirewallData>("proxmox.firewall", { host_id: p.hostId, node: p.node, kind: p.kind, vmid: p.vmid });
      const freshRules = Array.isArray(fresh.rules) ? fresh.rules : [];
      const freshRule = ruleAt(freshRules, pos);
      if (!freshRule || ownRuleSignature(freshRule) !== ownRuleSignature(rule)) {
        setData(fresh);
        setError(staleRuleSentence(pos));
        return;
      }
      const allows = (row: Rule) => text(row, ["type"], "in") === "in" && /accept|allow/i.test(text(row, ["action"], "")) && ruleEnabled(row);
      const last = enabled(fresh.options) && allows(freshRule) && !freshRules.some((row) => row !== freshRule && allows(row));
      const ok = await sure(
        last ? "Block incoming traffic?" : "Remove this firewall rule?",
        last ? `Nothing will be able to connect to ${p.name}, OpsDesk and SSH included, until a rule allows it.` : ruleSentence(rule),
        last ? "Remove rule" : "Remove",
        true,
      );
      if (!ok) return;
      await performAction(p, "firewall_rule_remove", { pos }, p.name);
      void reload("Firewall rule removed.");
    } catch (e) {
      setError(failText(e));
    } finally {
      setActionBusy(false);
    }
  }

  async function moveRule(rule: Rule, direction: -1 | 1) {
    if (actionBusy) return;
    const pos = Number(rule.pos ?? 0);
    const target = pos + direction;
    if (target < 0) return;
    setActionBusy(true);
    setError("");
    try {
      const fresh = await read<FirewallData>("proxmox.firewall", { host_id: p.hostId, node: p.node, kind: p.kind, vmid: p.vmid });
      const freshRules = Array.isArray(fresh.rules) ? fresh.rules : [];
      const freshRule = ruleAt(freshRules, pos);
      if (!freshRule || ownRuleSignature(freshRule) !== ownRuleSignature(rule)) {
        setData(fresh);
        setError(staleRuleSentence(pos));
        return;
      }
      // Proxmox puts it in front of the rule that is at `moveto` now.
      await performAction(p, "firewall_rule_change", { pos, moveto: direction < 0 ? target : target + 1 });
      void reload("Firewall rule moved.");
    } catch (e) {
      setError(failText(e));
    } finally {
      setActionBusy(false);
    }
  }

  async function removeAlias(alias: Alias) {
    if (actionBusy) return;
    const name = text(alias, ["name"]);
    if (!name) return;
    if (!(await sure(`Remove the address name ${name}?`, "Rules that use it stop working.", "Remove", true))) return;
    setActionBusy(true);
    setError("");
    try {
      await performAction(p, "firewall_alias_remove", { name }, p.name);
      void reload("Address name removed.");
    } catch (e) {
      setError(failText(e));
    } finally {
      setActionBusy(false);
    }
  }

  async function removeIpSet(ipset: IpSet) {
    if (actionBusy) return;
    const name = text(ipset, ["name", "id"]);
    if (!name) return;
    if (!(await sure(`Remove the address group ${name}?`, "Rules that use it stop working.", "Remove", true))) return;
    setActionBusy(true);
    setError("");
    try {
      await performAction(p, "firewall_ipset_remove", { name }, p.name);
      void reload("Address group removed.");
    } catch (e) {
      setError(failText(e));
    } finally {
      setActionBusy(false);
    }
  }

  async function removeEntry(ipset: IpSet, entry: IpSetEntry) {
    if (actionBusy) return;
    const name = text(ipset, ["name", "id"]);
    const address = text(entry, ["cidr", "address", "network", "name"]);
    if (!name || !address) return;
    if (!(await sure(`Remove ${address} from ${name}?`, "Rules that use this group no longer apply to it.", "Remove", true))) return;
    setActionBusy(true);
    setError("");
    try {
      await performAction(p, "firewall_ipset_entry_remove", { name, cidr: address }, p.name);
      void reload("Address removed.");
    } catch (e) {
      setError(failText(e));
    } finally {
      setActionBusy(false);
    }
  }

  if (loading && !data) return <p class="dk-muted" role="status">Reading the guest firewall…</p>;
  if (!data) {
    return (
      <div class="px-stack px-fw">
        <p class="dk-err" role="alert">
          {error || "The guest firewall could not be read."}{" "}
          <button type="button" class="dk-link" onClick={() => void reload()}>Try again</button>
        </p>
      </div>
    );
  }

  return (
    <div class="px-stack px-fw">
      {error && <p class="dk-err" role="alert">{error}</p>}
      {note && <p class="dk-ok" role="status">{note}</p>}
      {guestOff && <p class="px-warn">The guest firewall is off, so these rules do nothing until it is turned on.</p>}
      {cardOff && <p class="px-warn">A network card has its firewall off, so traffic on that card may not be checked.</p>}

      <section class="px-section" aria-label="Firewall options">
        <h2 class="ph-section">Options</h2>
        {data ? <OptionsForm p={p} data={data} reload={() => void reload("Firewall options saved.")} /> : !loading && <p class="dk-muted">The firewall settings could not be read.</p>}
      </section>

      <section class="px-section" aria-label="Firewall rules">
        <div class="px-head">
          <h2 class="ph-section">Rules</h2>
          <button type="button" class="dk-btn primary" onClick={() => openRule(p, undefined, rules.length, () => void reload(), (msg) => void reload(msg))}>+ Add rule</button>
        </div>
        {rules.length === 0 && <p class="dk-muted">No firewall rules.</p>}
        {rules.length > 0 && (
          <ol class="px-fw-rules">
            {rules.map((rule, index) => (
              <li key={text(rule, ["pos"], String(index))}>
                <span class={ruleEnabled(rule) ? "px-fw-rule" : "px-fw-rule px-fw-off"}>
                  <strong>{ruleSentence(rule)}</strong>
                </span>
                <span class="px-acts">
                  <button type="button" class="dk-btn" disabled={actionBusy || index === 0} onClick={() => void moveRule(rule, -1)} aria-label={`Move rule ${index + 1} up`}>Up</button>
                  <button type="button" class="dk-btn" disabled={actionBusy || index === rules.length - 1} onClick={() => void moveRule(rule, 1)} aria-label={`Move rule ${index + 1} down`}>Down</button>
                  <button type="button" class="dk-btn" disabled={actionBusy} onClick={() => openRule(p, rule, index, () => void reload(), (msg) => void reload(msg))}>Change</button>
                  <button type="button" class="dk-btn" disabled={actionBusy} onClick={() => void removeRule(rule)}>Remove</button>
                </span>
              </li>
            ))}
          </ol>
        )}
      </section>

      <details class="px-more px-fw-more">
        <summary>Address names and address groups</summary>
        <section class="px-section" aria-label="Address names">
          <div class="px-head">
            <h3>Address names</h3>
            <button type="button" class="dk-btn" onClick={() => openName(p, "alias", undefined, () => void reload("Address name added."))}>+ Add name</button>
          </div>
          {aliases.length === 0 && <p class="dk-muted">No address names.</p>}
          {aliases.map((alias) => {
            const name = text(alias, ["name", "id"]);
            return (
              <div class="px-fw-address" key={name}>
                <span><strong>{name}</strong>{text(alias, ["cidr", "address", "network"]) && <span class="dk-muted"> · {text(alias, ["cidr", "address", "network"])}</span>}</span>
                <span class="px-acts">
                  <button type="button" class="dk-btn" disabled={actionBusy} onClick={() => openName(p, "alias", alias, () => void reload("Address name changed."))}>Change</button>
                  <button type="button" class="dk-btn" disabled={actionBusy} onClick={() => void removeAlias(alias)}>Remove</button>
                </span>
              </div>
            );
          })}
        </section>
        <section class="px-section" aria-label="Address groups">
          <div class="px-head">
            <h3>Address groups</h3>
            <button type="button" class="dk-btn" onClick={() => openName(p, "ipset", undefined, () => void reload("Address group added."))}>+ Add group</button>
          </div>
          {ipsets.length === 0 && <p class="dk-muted">No address groups.</p>}
          {ipsets.map((ipset) => {
            const name = text(ipset, ["name", "id"]);
            const entries = Array.isArray(ipset.entries) ? ipset.entries : [];
            return (
              <div class="px-fw-ipset" key={name}>
                <div class="px-head">
                  <strong>{name}</strong>
                  <div class="px-acts">
                    <button type="button" class="dk-btn" disabled={actionBusy} onClick={() => void ask<void>(`Add address to ${name}`, (close) => (
                      <EntryForm p={p} ipset={name} close={() => close()} reload={() => void reload("Address added.")} />
                    ), true)}>+ Add address</button>
                    <button type="button" class="dk-btn" disabled={actionBusy} onClick={() => void removeIpSet(ipset)}>Remove group</button>
                  </div>
                </div>
                {entries.length === 0 && <p class="dk-muted">No addresses.</p>}
                {entries.map((entry, index) => (
                  <div class="px-fw-address" key={text(entry, ["cidr", "address", "network", "name"], String(index))}>
                    <span>{text(entry, ["cidr", "address", "network", "name"])}</span>
                    <button type="button" class="dk-btn" disabled={actionBusy} onClick={() => void removeEntry(ipset, entry)}>Remove</button>
                  </div>
                ))}
              </div>
            );
          })}
        </section>
      </details>

      <section class="px-section" aria-label="Recent firewall log">
        <h2 class="ph-section">Recent log</h2>
        {log.length === 0 && <p class="dk-muted">No recent firewall log lines.</p>}
        {log.length > 0 && <pre class="px-log">{log.join("\n")}</pre>}
      </section>
    </div>
  );
}
