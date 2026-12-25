// One guest's settings, built from Proxmox's own description of them: groups down the side,
// only settings that are set at first, the rest behind Add a setting, saved with the digest.
import { useEffect, useRef, useState } from "preact/hooks";
import { ApiFailure, call, read } from "../../api";
import { failText } from "../../crash";
import { Status } from "./bits";
import { pendingLabel, truthy } from "./data";
import {
  checkValues,
  RiskWindow,
  SchemaForm, newEntry, settingName,
  useChoices,
  useSchema,
  type Field,
  type Value,
  type Values,
} from "./form";
import "./settings.css";

const GROUP_ORDER = ["general", "cpu", "memory", "disk", "network", "dns", "options", "cloudinit", "display", "devices", "other"] as const;
type GroupId = (typeof GROUP_ORDER)[number];

const GROUP_LABEL: Record<GroupId, string> = {
  general: "General",
  cpu: "Processor",
  memory: "Memory",
  disk: "Disks",
  network: "Network",
  dns: "DNS",
  options: "Options",
  cloudinit: "Cloud-init",
  display: "Display",
  devices: "Devices",
  other: "Other",
};

type PendingEntry = { key: string; value?: unknown; next?: unknown; removed?: boolean };
type ConfigData = {
  digest: string;
  values: Record<string, string>;
  parts: Record<string, Record<string, unknown>>;
  pending: PendingEntry[];
};
type ConfigSetResult = {
  message?: unknown;
  [key: string]: unknown;
};

function groupOf(field: Field): GroupId {
  const group = String(field.group ?? "other");
  return (GROUP_ORDER as readonly string[]).includes(group) ? (group as GroupId) : "other";
}

function errCode(e: unknown): string {
  return e instanceof ApiFailure ? e.error.code : "";
}

function errList(e: unknown, key: string): string[] {
  if (!(e instanceof ApiFailure)) return [];
  const value = e.error[key];
  return Array.isArray(value) ? value.map(String) : [];
}

function normalizeParts(parts: Record<string, unknown>): Record<string, string | number | boolean> {
  const out: Record<string, string | number | boolean> = {};
  for (const [key, value] of Object.entries(parts)) {
    if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") out[key] = value;
    else if (value !== undefined && value !== null) out[key] = String(value);
  }
  return out;
}

function indexedBase(key: string): string {
  return key.replace(/\[n\]$/i, "").replace(/\[[0-9]*\]$/, "").replace(/[0-9]+$/, "");
}

/** Proxmox describes indexed settings as one field (for example net) and the guest has net0, net1. */
function matchesField(field: Field, key: string): boolean {
  if (field.key === key) return true;
  if (!field.indexed) return false;
  const base = indexedBase(field.key);
  if (!base || !key.startsWith(base)) return false;
  return /^[0-9]+$/.test(key.slice(base.length));
}

function fieldForKey(key: string, fields: Field[]): Field | undefined {
  return fields.find((f) => f.key === key) ?? fields.find((f) => matchesField(f, key));
}

function isSecret(key: string, field: Field | undefined): boolean {
  if (field && /password|secret|private/i.test(String(field.format ?? ""))) return true;
  return /(password|passwd|secret|priv(?:ate)?[-_]?key|ssh[-_]?keys?|sshkeys)/i.test(key);
}

function showValue(key: string, value: unknown, field: Field | undefined): string {
  if (isSecret(key, field)) {
    if (value === undefined || value === null || value === "" || value === false) return "not set";
    return "set";
  }
  if (value === undefined || value === null) return "";
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (typeof value === "object") {
    try {
      return JSON.stringify(value);
    } catch {
      return String(value);
    }
  }
  return String(value);
}

function secretSentence(field: Field): string {
  const key = field.key.toLowerCase();
  const format = String(field.format ?? "").toLowerCase();
  if (/password|passwd/.test(key) || /password/.test(format)) return "A password is set. It is never shown.";
  if (/key|ssh/.test(key)) return "A key is set. It is never shown.";
  return "A secret is set. It is never shown.";
}

function secretIsSet(field: Field, base: Values, draft: Values): boolean {
  if (Object.keys(base).some((key) => matchesField(field, key))) return true;
  return Object.keys(draft).some((key) => matchesField(field, key) && !isEmptyValue(draft[key]));
}

function convertRaw(field: Field | undefined, raw: string): Value {
  if (!field) return raw;
  if (field.type === "boolean") return truthy(raw);
  if (field.type === "integer" || field.type === "number") {
    const text = raw.trim();
    if (text === "") return "";
    const number = Number(text);
    return Number.isFinite(number) ? number : raw;
  }
  return raw;
}

function normalizeConfig(input: unknown): ConfigData {
  const obj = (input && typeof input === "object" ? input : {}) as Record<string, unknown>;
  const values: Record<string, string> = {};
  if (obj.values && typeof obj.values === "object" && !Array.isArray(obj.values)) {
    for (const [key, value] of Object.entries(obj.values as Record<string, unknown>)) {
      values[key] = value === undefined || value === null ? "" : typeof value === "string" ? value : String(value);
    }
  }
  const parts: Record<string, Record<string, unknown>> = {};
  if (obj.parts && typeof obj.parts === "object" && !Array.isArray(obj.parts)) {
    for (const [key, value] of Object.entries(obj.parts as Record<string, unknown>)) {
      if (value && typeof value === "object" && !Array.isArray(value)) parts[key] = value as Record<string, unknown>;
    }
  }
  const pending: PendingEntry[] = Array.isArray(obj.pending)
    ? obj.pending
        .filter((item) => item && typeof item === "object")
        .map((item) => {
          const row = item as Record<string, unknown>;
          return {
            key: String(row.key ?? ""),
            value: row.value,
            next: row.next,
            removed: Boolean(row.removed),
          };
        })
        .filter((item) => item.key)
    : [];
  return {
    digest: typeof obj.digest === "string" ? obj.digest : "",
    values,
    parts,
    pending,
  };
}

function buildValues(raw: ConfigData, fields: Field[]): Values {
  const out: Values = {};
  for (const [key, value] of Object.entries(raw.values)) {
    if (key in raw.parts) continue;
    out[key] = convertRaw(fieldForKey(key, fields), value);
  }
  for (const [key, parts] of Object.entries(raw.parts)) out[key] = normalizeParts(parts);
  return out;
}

function defaultValue(field: Field): Value {
  const fallback: unknown = field.default;
  if (fallback !== undefined && fallback !== null && fallback !== "") {
    if (typeof fallback === "boolean" || typeof fallback === "number") return fallback;
    if (typeof fallback === "string") return convertRaw(field, fallback);
    if (typeof fallback === "object" && !Array.isArray(fallback)) return normalizeParts(fallback as Record<string, unknown>);
  }
  if (field.type === "boolean") return false;
  if (field.type === "parts") return {};
  if (field.type === "integer" || field.type === "number") return "";
  if (field.type === "enum") {
    const choices: unknown = field.choices;
    if (Array.isArray(choices) && choices.length) {
      const first: unknown = choices[0];
      if (first && typeof first === "object" && "value" in (first as Record<string, unknown>)) {
        return String((first as { value: unknown }).value);
      }
      return String(first);
    }
  }
  return "";
}

function addDefault(map: Values, field: Field, choices: Parameters<typeof newEntry>[2]): void {
  if (field.indexed) {
    const base = indexedBase(field.key);
    let index = 0;
    while (Object.prototype.hasOwnProperty.call(map, `${base}${index}`)) index += 1;
    map[`${base}${index}`] = base === "net" ? newEntry(field, index, choices) : defaultValue(field);
    return;
  }
  if (!Object.prototype.hasOwnProperty.call(map, field.key)) map[field.key] = defaultValue(field);
}

function canonical(value: unknown, field: Field | undefined): string {
  if (value === undefined) return "\u0000undefined";
  if (value === null) return "\u0000null";
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b));
    return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${canonical(item, undefined)}`).join(",")}}`;
  }
  if (typeof value === "boolean") return value ? "true" : "false";
  if (field && (field.type === "integer" || field.type === "number")) {
    const text = String(value).trim();
    if (text !== "" && Number.isFinite(Number(text))) return `n:${Number(text)}`;
    return `s:${text}`;
  }
  return `s:${String(value)}`;
}

function sameValue(a: unknown, b: unknown, field: Field | undefined): boolean {
  return canonical(a, field) === canonical(b, field);
}

function isEmptyValue(value: unknown): boolean {
  if (value === undefined || value === null) return true;
  if (typeof value === "string") return value.trim() === "";
  if (typeof value === "object") return Object.keys(value as Record<string, unknown>).length === 0;
  return false;
}

function payloadValue(field: Field | undefined, value: Value): Value {
  if (field?.type === "integer" || field?.type === "number") {
    if (typeof value === "number") return value;
    const text = String(value).trim();
    if (text === "") return "";
    const number = Number(text);
    return Number.isFinite(number) ? number : value;
  }
  if (field?.type === "boolean") return typeof value === "boolean" ? value : truthy(value);
  if (value && typeof value === "object" && !Array.isArray(value)) return normalizeParts(value as Record<string, unknown>);
  return value;
}

function diffValues(base: Values, draft: Values, fields: Field[]): { set: Values; remove: string[] } {
  const set: Values = {};
  const remove: string[] = [];
  const keys = new Set([...Object.keys(base), ...Object.keys(draft)]);
  for (const key of keys) {
    const field = fieldForKey(key, fields);
    if (field?.locked) continue;
    const inBase = Object.prototype.hasOwnProperty.call(base, key);
    const inDraft = Object.prototype.hasOwnProperty.call(draft, key);
    const before = inBase ? base[key] : undefined;
    const after = inDraft ? draft[key] : undefined;
    if (inBase === inDraft && sameValue(before, after, field)) continue;
    if (inBase && (!inDraft || isEmptyValue(after))) {
      remove.push(key);
      continue;
    }
    if (!inDraft || isEmptyValue(after)) continue;
    set[key] = payloadValue(field, after as Value);
  }
  return { set, remove };
}

function pendingText(entry: PendingEntry, field: Field | undefined): string {
  if (entry.removed) return "will be removed";
  const hasNext = entry.next !== undefined && entry.next !== null;
  const value = hasNext ? entry.next : entry.value;
  if (value === undefined || value === null) return "waits for a restart";
  const text = showValue(entry.key, value, field);
  return text ? `will be ${text}` : "will be cleared";
}

function pendingRowsOf(raw: ConfigData, fields: Field[], extra: string[]): { key: string; label: string; text: string }[] {
  const rows: { key: string; label: string; text: string }[] = [];
  const seen = new Set<string>();
  for (const entry of raw.pending) {
    if (!entry.key || seen.has(entry.key)) continue;
    seen.add(entry.key);
    rows.push({ key: entry.key, label: pendingLabel(entry.key), text: pendingText(entry, fieldForKey(entry.key, fields)) });
  }
  for (const key of extra) {
    if (!key || seen.has(key)) continue;
    seen.add(key);
    rows.push({ key, label: pendingLabel(key), text: "waits for a restart" });
  }
  return rows;
}

function stringList(value: unknown): string[] {
  if (Array.isArray(value)) return value.map((item) => String(item)).filter(Boolean);
  if (typeof value === "string") return value.split(/[,\s]+/).map((item) => item.trim()).filter(Boolean);
  if (value && typeof value === "object") {
    return Object.entries(value as Record<string, unknown>)
      .filter(([, item]) => Boolean(item))
      .map(([key]) => key);
  }
  return [];
}

function restartKeysOf(result: ConfigSetResult): string[] {
  for (const key of ["restart", "restart_keys", "reboot", "needs_restart", "restart_needed", "restart_required", "pending_restart", "waiting", "pending"]) {
    const list = stringList(result[key]);
    if (list.length) return list;
  }
  return [];
}

export function GuestSettings({ hostId, node, kind, vmid, name, onChanged }: {
  hostId: string;
  node: string;
  kind: "lxc" | "qemu";
  vmid: number;
  name: string;
  onChanged: () => void;
}) {
  const { schema, error: schemaError, reload: reloadSchema } = useSchema(hostId, kind);
  const { choices, error: choicesError, reload: reloadChoices } = useChoices(hostId, node);
  const fields = (schema?.config ?? []).filter((f) => f.group !== "disk"); // disks have their own tab
  const grouped = new Map<GroupId, Field[]>();
  for (const id of GROUP_ORDER) grouped.set(id, []);
  for (const field of fields) grouped.get(groupOf(field))!.push(field);
  const groupIds = GROUP_ORDER.filter((id) => (grouped.get(id)?.length ?? 0) > 0);
  const groupKey = groupIds.join("|");

  const [raw, setRaw] = useState<ConfigData | null>(null);
  const [base, setBase] = useState<Values>({});
  const [draft, setDraft] = useState<Values>({});
  const [added, setAdded] = useState<string[]>([]);
  const [activeGroup, setActiveGroup] = useState<GroupId>("general");
  const [addOpen, setAddOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(false);
  const [configError, setConfigError] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [risks, setRisks] = useState<string[] | null>(null);
  const [restartKeys, setRestartKeys] = useState<string[]>([]);
  const [gate, setGate] = useState("");
  const searchRef = useRef<HTMLInputElement>(null);
  const addBtnRef = useRef<HTMLButtonElement>(null);
  const paneRef = useRef<HTMLElement>(null);
  const focusPane = useRef(false);

  const identity = `${hostId}\u0000${node}\u0000${kind}\u0000${vmid}`;

  useEffect(() => {
    setRaw(null);
    setBase({});
    setDraft({});
    setAdded([]);
    setActiveGroup("general");
    setAddOpen(false);
    setQuery("");
    setLoading(false);
    setConfigError("");
    setError("");
    setNote("");
    setRisks(null);
    setRestartKeys([]);
    setGate(identity);
  }, [identity]);

  useEffect(() => {
    if (!schema || gate !== identity) return;
    let stop = false;
    setLoading(true);
    setConfigError("");
    read<unknown>("proxmox.config", { host_id: hostId, node, kind, vmid }).then(
      (result) => {
        if (stop) return;
        const next = normalizeConfig(result);
        const nextValues = buildValues(next, schema.config);
        setRaw(next);
        setBase(nextValues);
        setDraft(nextValues);
        setAdded([]);
        setLoading(false);
      },
      (e) => {
        if (stop) return;
        setConfigError(failText(e));
        setLoading(false);
      },
    );
    return () => {
      stop = true;
    };
  }, [gate, identity, schema, hostId, node, kind, vmid]);

  useEffect(() => {
    if (groupIds.length && !groupIds.includes(activeGroup)) setActiveGroup(groupIds[0]);
  }, [groupKey]);

  useEffect(() => {
    if (addOpen) searchRef.current?.focus();
  }, [addOpen]);

  useEffect(() => {
    if (!addOpen && focusPane.current) {
      focusPane.current = false;
      paneRef.current?.focus({ preventScroll: true });
    }
  }, [addOpen, activeGroup]);

  const guestLabel = name?.trim() || "this guest";
  const baseKeys = Object.keys(base);
  const activeFieldsAll = fields.filter((field) => added.includes(field.key) || baseKeys.some((key) => matchesField(field, key)));
  const activeFieldsGroup = activeFieldsAll.filter((field) => groupOf(field) === activeGroup);
  const secretNotes = Array.from(new Set(
    activeFieldsGroup
      .filter((field) => isSecret(field.key, field) && secretIsSet(field, base, draft))
      .map(secretSentence),
  ));
  const checkFields = activeFieldsAll.filter((field) => !field.locked);
  const liveErrors = schema ? checkValues(checkFields, draft) : {};
  const diff = raw && schema ? diffValues(base, draft, fields) : { set: {}, remove: [] };
  const changeCount = Object.keys(diff.set).length + diff.remove.length;
  const pendingRows = raw ? pendingRowsOf(raw, fields, restartKeys) : [];
  const activeKeys = new Set(activeFieldsAll.map((field) => field.key));
  const candidates = fields.filter((field) => !activeKeys.has(field.key));
  const needle = query.trim().toLowerCase();
  const shownCandidates = candidates.filter((field) => {
    if (!needle) return true;
    const haystack = `${field.key} ${settingName(field.key)} ${String(field.help ?? "")} ${GROUP_LABEL[groupOf(field)]}`.toLowerCase();
    return needle.split(/\s+/).every((part) => haystack.includes(part));
  });

  function handleChange(next: Values) {
    setDraft((previous) => {
      const out: Values = { ...previous };
      for (const key of Object.keys(previous)) {
        if (!(key in next) && activeFieldsGroup.some((field) => matchesField(field, key))) delete out[key];
      }
      for (const key of Object.keys(next)) out[key] = next[key];
      return out;
    });
  }

  function addSetting(field: Field) {
    setAdded((previous) => (previous.includes(field.key) ? previous : [...previous, field.key]));
    setDraft((previous) => {
      const next: Values = { ...previous };
      if (field.indexed) {
        const exists = Object.keys(next).some((key) => matchesField(field, key));
        if (!exists) addDefault(next, field, choices);
      } else if (!Object.prototype.hasOwnProperty.call(next, field.key)) {
        next[field.key] = defaultValue(field);
      }
      return next;
    });
    setActiveGroup(groupOf(field));
    setQuery("");
    focusPane.current = true;
    setAddOpen(false);
  }

  function closeAdd() {
    setAddOpen(false);
    setQuery("");
    requestAnimationFrame(() => addBtnRef.current?.focus());
  }

  async function retryConfig() {
    if (!schema) return;
    setLoading(true);
    setConfigError("");
    try {
      const next = normalizeConfig(await read<unknown>("proxmox.config", { host_id: hostId, node, kind, vmid }));
      const nextValues = buildValues(next, schema.config);
      setRaw(next);
      setBase(nextValues);
      setDraft(nextValues);
      setAdded([]);
      setError("");
      setNote("");
    } catch (e) {
      setConfigError(failText(e));
    } finally {
      setLoading(false);
    }
  }

  async function reloadKeepDraft(): Promise<void> {
    if (!schema) return;
    const next = normalizeConfig(await read<unknown>("proxmox.config", { host_id: hostId, node, kind, vmid }));
    const nextBase = buildValues(next, schema.config);
    const merged: Values = { ...nextBase };
    const keys = new Set([...Object.keys(draft), ...Object.keys(base)]);
    for (const key of keys) {
      const inDraft = Object.prototype.hasOwnProperty.call(draft, key);
      const inBase = Object.prototype.hasOwnProperty.call(base, key);
      const field = fieldForKey(key, schema.config);
      const edited = inDraft !== inBase || (inDraft && !sameValue(draft[key], base[key], field));
      if (!edited) continue;
      if (inDraft) merged[key] = draft[key];
      else delete merged[key];
    }
    for (const key of added) {
      const field = schema.config.find((item) => item.key === key);
      if (!field) continue;
      if (!Object.keys(merged).some((item) => matchesField(field, item))) addDefault(merged, field, choices);
    }
    setRaw(next);
    setBase(nextBase);
    setDraft(merged);
  }

  async function send(accept: string[]) {
    if (!raw || !schema) return;
    const validation = checkValues(checkFields, draft);
    const badKeys = Object.keys(validation);
    if (badKeys.length) {
      const badField = fieldForKey(badKeys[0], fields);
      if (badField) setActiveGroup(groupOf(badField));
      setNote("");
      setError("Check the marked settings before saving.");
      return;
    }
    const changes = diffValues(base, draft, fields);
    if (!Object.keys(changes.set).length && !changes.remove.length) {
      setError("");
      setNote("Nothing has changed.");
      return;
    }
    setBusy(true);
    setError("");
    setNote("");
    setRisks(null);
    try {
      const result = (await call<ConfigSetResult>("proxmox.config_set", {
        host_id: hostId,
        node,
        kind,
        vmid,
        digest: raw.digest,
        set: changes.set,
        remove: changes.remove,
        accept,
      })) ?? {};
      const message = typeof result.message === "string" && result.message.trim() ? result.message.trim() : "Saved.";
      setNote(message);
      setRestartKeys(restartKeysOf(result));
      try {
        const next = normalizeConfig(await read<unknown>("proxmox.config", { host_id: hostId, node, kind, vmid }));
        const nextValues = buildValues(next, schema.config);
        setRaw(next);
        setBase(nextValues);
        setDraft(nextValues);
        setAdded([]);
      } catch (e) {
        setNote(`${message} The newest settings could not be loaded: ${failText(e)}`);
      }
      onChanged();
    } catch (e) {
      const code = errCode(e);
      if (code === "changed") {
        setError("Someone else changed this guest's settings, so nothing was saved. The newest settings are loaded and what you typed is kept.");
        try {
          await reloadKeepDraft();
        } catch (again) {
          setError(`Someone else changed this guest's settings, so nothing was saved. The newest settings could not be loaded: ${failText(again)}`);
        }
      } else if (code === "risks_not_accepted") {
        const list = errList(e, "risks");
        setError(failText(e));
        if (list.length) setRisks(list);
      } else {
        setError(failText(e));
      }
    } finally {
      setBusy(false);
    }
  }

  if (schemaError) {
    return (
      <div class="px-stack">
        <p class="dk-err" role="alert">
          {schemaError} <button type="button" class="dk-link" onClick={reloadSchema}>Try again</button>
        </p>
      </div>
    );
  }
  if (!schema) return <p class="dk-muted" role="status">Reading the settings Proxmox offers…</p>;
  if (!raw && configError) {
    return (
      <div class="px-stack">
        <p class="dk-err" role="alert">
          {configError} <button type="button" class="dk-link" onClick={() => void retryConfig()}>Try again</button>
        </p>
      </div>
    );
  }
  if (!raw) return <p class="dk-muted" role="status">{loading ? "Reading this guest's settings…" : "Loading the settings…"}</p>;

  const locked = busy || risks !== null;

  return (
    <div class="px-stack gs-stack">
      {pendingRows.length > 0 && (
        <section class="gs-pending" aria-label="Waiting for a restart">
          <p class="px-warn">Waiting for a restart of {guestLabel}:</p>
          <ul class="gs-pendinglist">
            {pendingRows.map((row) => (
              <li key={row.key}>
                <span>{row.label}</span> <span class="dk-muted">{row.text}</span>
              </li>
            ))}
          </ul>
        </section>
      )}
      {choicesError && (
        <p class="dk-err" role="alert">
          {choicesError} <button type="button" class="dk-link" onClick={reloadChoices}>Try again</button>
        </p>
      )}
      {configError && raw && (
        <p class="dk-err" role="alert">
          {configError} <button type="button" class="dk-link" onClick={() => void retryConfig()}>Try again</button>
        </p>
      )}
      <div class="gs-layout">
        <nav class="gs-groups" aria-label="Setting groups">
          <ul>
            {groupIds.map((id) => (
              <li key={id}>
                <button
                  type="button"
                  class={id === activeGroup ? "on" : ""}
                  aria-current={id === activeGroup ? "page" : undefined}
                  onClick={() => setActiveGroup(id)}
                >
                  {GROUP_LABEL[id]}
                </button>
              </li>
            ))}
          </ul>
        </nav>
        <div class="gs-pane">
          <section class="gs-group" aria-label={GROUP_LABEL[activeGroup]} tabIndex={-1} ref={paneRef}>
            <h3 class="gs-title">{GROUP_LABEL[activeGroup]}</h3>
            {activeFieldsGroup.length === 0 ? (
              <>
                <p class="dk-muted">No settings in this group have a value yet.</p>
                <Status error={error} note={note} />
              </>
            ) : (
              <form
                class="px-form gs-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  void send([]);
                }}
              >
                {secretNotes.length > 0 && <p class="dk-muted">{secretNotes.join(" ")}</p>}
                <SchemaForm
                  fields={activeFieldsGroup}
                  values={draft}
                  onChange={handleChange}
                  choices={choices}
                  errors={liveErrors}
                  disabled={locked}
                />
                <Status error={error} note={note} />
                <div class="px-actions gs-actions">
                  <span class="dk-muted">
                    {changeCount ? `${changeCount} ${changeCount === 1 ? "change" : "changes"}` : "No changes yet"}
                  </span>
                  <button type="submit" class="dk-btn primary" disabled={locked}>{busy ? "Saving…" : "Save"}</button>
                </div>
              </form>
            )}
            <div class="gs-toolbar">
              <button
                ref={addBtnRef}
                type="button"
                class="dk-btn gs-addbtn"
                aria-expanded={addOpen}
                aria-controls="gs-add-panel"
                disabled={locked}
                onClick={() => {
                  setQuery("");
                  setAddOpen((open) => !open);
                }}
              >
                <span aria-hidden="true">+</span> Add a setting
              </button>
            </div>
            {addOpen && (
              <div class="gs-add" id="gs-add-panel">
                <label class="gs-search">
                  <span class="px-sr">Search all other settings</span>
                  <input
                    ref={searchRef}
                    type="search"
                    value={query}
                    placeholder="Search by name or help text"
                    aria-label="Search all other settings"
                    onInput={(e) => setQuery(e.currentTarget.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Escape") {
                        e.preventDefault();
                        closeAdd();
                      }
                    }}
                  />
                </label>
                {shownCandidates.length === 0 ? (
                  <p class="dk-muted">Nothing more to add with that name. What this guest already has is under its group.</p>
                ) : (
                  <ul class="gs-addlist">
                    {shownCandidates.map((field) => (
                      <li class="gs-addrow" key={field.key}>
                        <span class="gs-addtext">
                          <strong>{settingName(field.key)}</strong>
                          <small>
                            {GROUP_LABEL[groupOf(field)]}
                            {field.help ? ` — ${String(field.help)}` : ""}
                          </small>
                        </span>
                        <button
                          type="button"
                          class="dk-btn"
                          aria-label={`Add ${field.key}`}
                          disabled={locked}
                          onClick={() => addSetting(field)}
                        >
                          Add
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </section>
        </div>
      </div>
      {risks !== null && (
        <RiskWindow
          risks={risks}
          onAccept={(accepted) => {
            setRisks(null);
            void send(accepted);
          }}
          onClose={() => {
            setRisks(null);
            setError("");
            setNote("Nothing was saved.");
          }}
        />
      )}
    </div>
  );
}
