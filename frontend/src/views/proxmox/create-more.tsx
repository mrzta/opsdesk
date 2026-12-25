// "More options" for New container and New VM: every field of schema.create not already asked
// by the short form, grouped one open at a time, searchable, with a count and clear buttons.
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { SchemaForm, checkValues, useChoices, useSchema } from "./form";
import type { Choices, Field, Value, Values } from "./form/types";
import "./create-more.css";

const GROUP_ORDER = [
  "general",
  "cpu",
  "memory",
  "disk",
  "network",
  "dns",
  "options",
  "cloudinit",
  "display",
  "devices",
  "other",
] as const;

const GROUP_LABEL: Record<string, string> = {
  general: "General",
  cpu: "CPU",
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

// Keys already collected by CtFields / VmFields in create.tsx.
const SHORT_KEYS: Record<"lxc" | "qemu", readonly string[]> = {
  lxc: [
    "node", "vmid", "hostname", "ostemplate", "storage", "rootfs",
    "cores", "memory", "swap", "net0", "ssh-public-keys", "nameserver",
    "onboot", "start", "unprivileged",
  ],
  qemu: [
    "node", "vmid", "name", "ostype", "cores", "memory", "storage",
    "scsi0", "ide2", "efidisk0", "tpmstate0", "net0", "onboot", "start",
  ],
};

const SECRET_KEY = /password|secret|token|privkey|private[-_]?key/i;

function groupLabel(group: string): string {
  return GROUP_LABEL[group] ?? (group ? group.charAt(0).toUpperCase() + group.slice(1) : "Other");
}

function fieldMatchesKey(field: Field, key: string): boolean {
  if (field.key === key) return true;
  if (field.indexed && key.startsWith(field.key) && /^\d+$/.test(key.slice(field.key.length))) return true;
  return false;
}

function isSet(v: Value | undefined): boolean {
  if (v === undefined || v === null) return false;
  if (typeof v === "string") return v.trim() !== "";
  if (typeof v === "number") return Number.isFinite(v);
  if (typeof v === "boolean") return true;
  if (typeof v === "object") {
    return Object.values(v).some((part) => {
      if (part === undefined || part === null) return false;
      if (typeof part === "string") return part.trim() !== "";
      if (typeof part === "number") return Number.isFinite(part);
      if (typeof part === "boolean") return true;
      return false;
    });
  }
  return false;
}

function formatChipValue(key: string, v: Value): string {
  if (SECRET_KEY.test(key)) return "set";
  if (typeof v === "boolean") return v ? "yes" : "no";
  if (typeof v === "number") return String(v);
  if (typeof v === "string") return v.trim();
  const entries = Object.entries(v).filter(([, p]) => {
    if (p === undefined || p === null) return false;
    if (typeof p === "string") return p.trim() !== "";
    return true;
  });
  return entries.map(([k, p]) => `${k}=${typeof p === "boolean" ? (p ? "yes" : "no") : String(p)}`).join(", ");
}

function matchesSearch(field: Field, needle: string): boolean {
  if (!needle) return true;
  if (field.key.toLowerCase().includes(needle)) return true;
  if ((field.help || "").toLowerCase().includes(needle)) return true;
  if (groupLabel(field.group || "other").toLowerCase().includes(needle)) return true;
  if (Array.isArray(field.parts)) {
    for (const p of field.parts) {
      if (p.key.toLowerCase().includes(needle) || (p.help || "").toLowerCase().includes(needle)) return true;
    }
  }
  return false;
}

function mergeSlice(prev: Values, next: Values, visible: Field[]): Values {
  const out: Values = {};
  for (const [k, v] of Object.entries(prev)) {
    if (!visible.some((f) => fieldMatchesKey(f, k)) && isSet(v)) {
      out[k] = v;
    }
  }
  for (const [k, v] of Object.entries(next)) {
    if (isSet(v)) out[k] = v;
  }
  return out;
}

type GroupBucket = { id: string; label: string; fields: Field[] };

export type CreateMoreProps = {
  hostId: string;
  node: string;
  kind: "lxc" | "qemu";
  extra: Values;
  onChange(next: Values): void;
  choices?: Choices | null;
  errors?: Record<string, string>;
  disabled?: boolean;
  exclude?: readonly string[];
};

export function CreateMore({
  hostId,
  node,
  kind,
  extra,
  onChange,
  choices,
  errors,
  disabled = false,
  exclude,
}: CreateMoreProps) {
  const { schema, error: schemaError, reload: reloadSchema } = useSchema(hostId, kind);
  // Only fetch choices here when the caller did not pass the prop (even if currently null/loading).
  const loadedChoices = useChoices(choices === undefined ? hostId : "", choices === undefined ? node : "");
  const effectiveChoices = choices === undefined ? loadedChoices.choices : choices;
  const choicesError = choices === undefined ? loadedChoices.error : "";

  const [open, setOpen] = useState(false);
  const [openGroup, setOpenGroup] = useState("");
  const [query, setQuery] = useState("");

  const excluded = useMemo(() => new Set(exclude ?? SHORT_KEYS[kind]), [exclude, kind]);

  const extraFields = useMemo(() => {
    const raw = schema?.create ?? [];
    return raw.filter((f) => !excluded.has(f.key));
  }, [schema, excluded]);

  const groups = useMemo<GroupBucket[]>(() => {
    const map = new Map<string, Field[]>();
    for (const f of extraFields) {
      const g = f.group || "other";
      const list = map.get(g);
      if (list) list.push(f);
      else map.set(g, [f]);
    }
    const order = new Map<string, number>(GROUP_ORDER.map((g, i) => [g, i]));
    const keys = [...map.keys()].sort((a, b) => {
      const ia = order.get(a) ?? GROUP_ORDER.length;
      const ib = order.get(b) ?? GROUP_ORDER.length;
      return ia !== ib ? ia - ib : a.localeCompare(b);
    });
    return keys.map((id) => ({ id, label: groupLabel(id), fields: map.get(id)! }));
  }, [extraFields]);

  const setEntries = useMemo(
    () => Object.entries(extra).filter(([, v]) => isSet(v)),
    [extra],
  );

  // Merge caller-supplied errors with live checks on values the user actually set.
  const allErrors = useMemo(() => {
    const setFields = extraFields.filter((f) => setEntries.some(([k]) => fieldMatchesKey(f, k)));
    const local = setFields.length > 0 ? checkValues(setFields, extra) : {};
    return { ...local, ...(errors ?? {}) };
  }, [extraFields, setEntries, extra, errors]);

  const findGroupForKey = (key: string): string => {
    for (const g of groups) {
      if (g.fields.some((f) => fieldMatchesKey(f, key))) return g.id;
    }
    return "other";
  };

  const errorsByGroup = useMemo(() => {
    const out: Record<string, Record<string, string>> = {};
    for (const [k, msg] of Object.entries(allErrors)) {
      if (!msg) continue;
      const gid = findGroupForKey(k);
      if (!groups.some((g) => g.id === gid)) continue;
      const bucket = out[gid] ?? {};
      bucket[k] = msg;
      out[gid] = bucket;
    }
    return out;
  }, [allErrors, groups]);

  const errorGroupIds = useMemo(
    () => groups.filter((g) => Object.keys(errorsByGroup[g.id] ?? {}).length > 0).map((g) => g.id),
    [groups, errorsByGroup],
  );

  // When a new error appears from submit validation, open the section and the first group with an error.
  const lastErrSig = useRef("");
  const errSig = Object.entries(errors ?? {})
    .filter(([, m]) => !!m)
    .map(([k, m]) => `${k}:${m}`)
    .sort()
    .join("|");
  useEffect(() => {
    if (errSig && errSig !== lastErrSig.current && errorGroupIds.length > 0) {
      setOpen(true);
      setQuery("");
      setOpenGroup(errorGroupIds[0]);
    }
    lastErrSig.current = errSig;
  }, [errSig, errorGroupIds]);

  const needle = query.trim().toLowerCase();
  const filteredFields = useMemo(
    () => (needle ? extraFields.filter((f) => matchesSearch(f, needle)) : []),
    [extraFields, needle],
  );

  const countForGroup = (g: GroupBucket): number =>
    setEntries.filter(([k]) => g.fields.some((f) => fieldMatchesKey(f, k))).length;

  function clearKey(key: string) {
    if (disabled) return;
    const next: Values = {};
    for (const [k, v] of Object.entries(extra)) {
      if (k !== key && isSet(v)) next[k] = v;
    }
    onChange(next);
  }

  function clearAll() {
    if (disabled) return;
    onChange({});
  }

  function jumpToKey(key: string) {
    const gid = findGroupForKey(key);
    setOpen(true);
    setQuery("");
    setOpenGroup(gid);
  }

  const totalSet = setEntries.length;
  const totalErrs = errorGroupIds.reduce((n, gid) => n + Object.keys(errorsByGroup[gid] ?? {}).length, 0);
  const countWord = totalSet === 1 ? "1 extra option set" : `${totalSet} extra options set`;

  return (
    <div class="px-cm" aria-label="More options">
      <div class="px-cm-head">
        <button
          type="button"
          class="px-cm-toggle"
          aria-expanded={open}
          aria-controls={`px-cm-panel-${kind}`}
          onClick={() => setOpen((v) => !v)}
        >
          <span class="px-cm-caret" aria-hidden="true">{open ? "▾" : "▸"}</span>
          <span>Every other setting</span>
        </button>
        {totalSet > 0 && <span class="px-cm-count">{countWord}</span>}
        {totalErrs > 0 && (
          <span class="px-cm-errcount" role="alert">
            {totalErrs === 1 ? "1 problem" : `${totalErrs} problems`}
          </span>
        )}
      </div>

      {totalSet > 0 && (
        <div class="px-cm-summary">
          <div class="px-cm-summaryline">
            <span class="dk-muted">{countWord}</span>
            <button type="button" class="dk-link" disabled={disabled} onClick={clearAll}>Clear all</button>
          </div>
          <ul class="px-cm-chips" aria-label="Set extra options">
            {setEntries.map(([k, v]) => {
              const hasErr = !!allErrors[k];
              return (
                <li key={k} class={`px-cm-chip${hasErr ? " bad" : ""}`}>
                  <button
                    type="button"
                    class="px-cm-chipjump"
                    title={hasErr ? allErrors[k] : `Open ${k}`}
                    onClick={() => jumpToKey(k)}
                  >
                    <span class="px-cm-chipkey">{k}</span>
                    <span class="px-cm-chipval">{formatChipValue(k, v)}</span>
                  </button>
                  <button
                    type="button"
                    class="px-cm-chipx"
                    aria-label={`Clear ${k}`}
                    disabled={disabled}
                    onClick={() => clearKey(k)}
                  >
                    ×
                  </button>
                </li>
              );
            })}
          </ul>
        </div>
      )}

      {errorGroupIds.length > 0 && !errorGroupIds.includes(openGroup) && (
        <p class="px-cm-errbar" role="alert">
          <span>Check:</span>
          {errorGroupIds.map((gid) => (
            <button
              key={gid}
              type="button"
              class="dk-link"
              onClick={() => {
                setOpen(true);
                setQuery("");
                setOpenGroup(gid);
              }}
            >
              {groupLabel(gid)} ({Object.keys(errorsByGroup[gid] ?? {}).length})
            </button>
          ))}
        </p>
      )}

      {open && (
        <div class="px-cm-body" id={`px-cm-panel-${kind}`}>
          {schemaError && !schema && (
            <p class="dk-err" role="alert">
              Could not read the Proxmox options: {schemaError}{" "}
              <button type="button" class="dk-link" onClick={reloadSchema}>Try again</button>
            </p>
          )}
          {!schema && !schemaError && (
            <p class="dk-muted" role="status">Reading Proxmox options…</p>
          )}
          {choicesError && (
            <p class="px-warn" role="status">
              Some lists could not be read: {choicesError}{" "}
              <button type="button" class="dk-link" onClick={loadedChoices.reload}>Try again</button>
            </p>
          )}
          {schema && extraFields.length === 0 && (
            <p class="dk-muted">No extra options are available for this guest type.</p>
          )}
          {schema && extraFields.length > 0 && (
            <>
              <div class="px-cm-search">
                <input
                  type="search"
                  placeholder="Search options by name or help"
                  aria-label="Search options"
                  value={query}
                  onInput={(e) => setQuery(e.currentTarget.value)}
                />
                {needle && (
                  <button type="button" class="dk-link" onClick={() => setQuery("")}>Clear</button>
                )}
              </div>

              {needle ? (
                <div class="px-cm-results">
                  <span class="dk-muted" role="status">
                    {filteredFields.length === 0
                      ? `No option matches "${query.trim()}".`
                      : filteredFields.length === 1
                        ? "1 matching option"
                        : `${filteredFields.length} matching options`}
                  </span>
                  {filteredFields.length > 0 && (
                    <SchemaForm
                      fields={filteredFields}
                      values={extra}
                      onChange={(next) => onChange(mergeSlice(extra, next, filteredFields))}
                      choices={effectiveChoices}
                      errors={allErrors}
                      disabled={disabled}
                    />
                  )}
                </div>
              ) : (
                <div class="px-cm-groups">
                  {groups.map((g) => {
                    const isOpen = openGroup === g.id;
                    const gSet = countForGroup(g);
                    const gErrs = Object.keys(errorsByGroup[g.id] ?? {}).length;
                    const panelId = `px-cm-g-${kind}-${g.id}`;
                    return (
                      <div class="px-cm-group" key={g.id}>
                        <button
                          type="button"
                          class={`px-cm-grouptrigger${isOpen ? " open" : ""}${gErrs > 0 ? " bad" : ""}`}
                          aria-expanded={isOpen}
                          aria-controls={panelId}
                          onClick={() => setOpenGroup(isOpen ? "" : g.id)}
                        >
                          <span class="px-cm-caret" aria-hidden="true">{isOpen ? "▾" : "▸"}</span>
                          <span class="px-cm-grouplabel">{g.label}</span>
                          <span class="px-cm-groupmeta">
                            {gSet > 0 && <span class="px-cm-count">{gSet} set</span>}
                            {gErrs > 0 && (
                              <span class="px-cm-errcount">
                                {gErrs === 1 ? "1 error" : `${gErrs} errors`}
                              </span>
                            )}
                          </span>
                        </button>
                        {isOpen && (
                          <div class="px-cm-grouppanel" id={panelId}>
                            <SchemaForm
                              fields={g.fields}
                              values={extra}
                              onChange={(next) => onChange(mergeSlice(extra, next, g.fields))}
                              choices={effectiveChoices}
                              errors={errorsByGroup[g.id]}
                              disabled={disabled}
                            />
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </>
          )}
        </div>
      )}
    </div>
  );
}
