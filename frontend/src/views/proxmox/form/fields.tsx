// The fields of a Proxmox form, built from the host's own description of its settings.
import { useId, useState } from "preact/hooks";
import { bytes } from "../../../format";
import { Field } from "../bits";
import { truthy } from "../data";
import type { Choices, Field as SchemaField, Value, Values } from "./types";
import "./fields.css";

type Scalar = string | number | boolean;
type Option = { value: string; label: string };
type Errors = Record<string, string>;

const GROUPS: Record<string, number> = {
  general: 0, cpu: 1, memory: 2, disk: 3, network: 4,
  dns: 5, options: 6, cloudinit: 7, display: 8, devices: 9, other: 10,
};
const FIRST_GROUPS = new Set(["general", "cpu", "memory", "disk", "network"]);
const MAX_OPEN = 6;

const LABELS: Record<string, string> = {
  hostname: "Name", name: "Name",
  ostemplate: "Template", template: "Template",
  cores: "CPU cores", cpuunits: "CPU weight", cpulimit: "CPU limit",
  memory: "Memory", balloon: "Minimum memory", swap: "Swap",
  rootfs: "Root disk", mp: "Mount point", net: "Network card",
  scsi: "SCSI disk", virtio: "VirtIO disk", sata: "SATA disk", ide: "IDE device",
  efidisk: "EFI disk", tpmstate: "TPM state",
  onboot: "Start with the server", protection: "Deletion protection",
  description: "Description", tags: "Tags", ostype: "System type", arch: "Architecture",
  features: "Features", unprivileged: "Unprivileged container", startup: "Startup order",
  hostpci: "PCI device", usb: "USB device", serial: "Serial port",
  vga: "Display", cdrom: "CD drive", iso: "System image",
  storage: "Storage", bridge: "Bridge", model: "Network model",
  firewall: "Firewall", vlan: "VLAN", ip: "Address", gw: "Gateway",
  nameserver: "DNS server", searchdomain: "Search domain",
  sshkeys: "SSH keys", password: "Password", ciuser: "Cloud-init user",
  cipassword: "Cloud-init password", sshpublickeys: "SSH public keys",
  "ssh public keys": "SSH public keys", numa: "Memory by processor socket (NUMA)", sockets: "Processor sockets",
  agent: "Guest agent", boot: "Start order of disks", bios: "Firmware (BIOS)", machine: "Machine type", acpi: "ACPI",
  hotplug: "Change while running", kvm: "Hardware virtualisation", tablet: "USB tablet pointer", hookscript: "Hook script",
  localtime: "Clock in local time", scsihw: "SCSI controller", watchdog: "Watchdog", rng0: "Random numbers from the server",
  smbios1: "Hardware identity (SMBIOS)", vmgenid: "VM generation ID", vmstatestorage: "Storage for a saved state",
  citype: "Cloud-init format", cicustom: "Cloud-init files", ciupgrade: "Update packages at first start", ipconfig: "Address of card",
  timezone: "Time zone", tty: "Terminals", console: "Console", cmode: "Console mode", unused: "Unused disk", dev: "Device",
  ro: "Read-only", iothread: "Own I/O thread", discard: "Give back freed space", ssd: "Show as SSD", media: "Kind",
  backup: "Include in backups", replicate: "Include in replication", cache: "Cache", aio: "Disk access (AIO)", quota: "User quotas",
  acl: "Access lists (ACL)", shared: "Shared between nodes", mountoptions: "Mount options", size: "Size", online: "Keep it running",
  restart: "Restart it there", bwlimit: "Speed limit (KiB/s)", hwaddr: "Hardware address (MAC)", macaddr: "Hardware address (MAC)",
  ip6: "IPv6 address", gw6: "IPv6 gateway", tag: "VLAN", trunks: "VLAN trunks", mtu: "MTU", rate: "Speed limit (MB/s)", link: "Cable",
  "link down": "Cable unplugged", queues: "Queues", digest: "Digest", lock: "Lock", node: "Node", cpu: "CPU model",
};

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function plainKey(key: string): string {
  return key.replace(/\[(?:n|\d+)\]$/i, "");
}

function baseKey(field: SchemaField): string {
  const key = plainKey(String(field.key ?? ""));
  return field.indexed ? key.replace(/\d+$/, "") : key;
}

export function humanize(key: string): string {
  const clean = plainKey(String(key ?? "")).replace(/[_-]+/g, " ").trim();
  if (!clean) return String(key ?? "");
  const lower = clean.toLowerCase();
  return LABELS[lower] ?? (clean.charAt(0).toUpperCase() + clean.slice(1));
}

function fieldType(field: SchemaField): string {
  return String(field.type ?? "string");
}

function lockedOf(field: SchemaField): string {
  return typeof field.locked === "string" ? field.locked.trim() : "";
}

function asNumber(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim() !== "") {
    const n = Number(value);
    if (Number.isFinite(n)) return n;
  }
  return undefined;
}

function textOf(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  if (typeof value === "number") return Number.isFinite(value) ? String(value) : "";
  if (typeof value === "boolean") return value ? "true" : "false";
  return "";
}

function isMap(value: unknown): value is Record<string, Scalar> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isWide(field: SchemaField): boolean {
  const key = String(field.key ?? "").toLowerCase();
  const type = fieldType(field);
  return field.indexed === true || type === "parts"
    || key.includes("description") || key.includes("notes") || key.includes("sshkey") || key.includes("ssh_key")
    || (asNumber(field.max_length) ?? 0) >= 120;
}

function groupRank(field: SchemaField): number {
  const group = String(field.group ?? "other");
  return GROUPS[group] ?? GROUPS.other;
}

function limitsOf(field: SchemaField): string {
  const type = fieldType(field);
  if (type !== "integer" && type !== "number") return "";
  const min = asNumber(field.min);
  const max = asNumber(field.max);
  if (min !== undefined && max !== undefined) return min === max ? `Only ${min}` : `From ${min} to ${max}`;
  if (min !== undefined) return `At least ${min}`;
  if (max !== undefined) return `At most ${max}`;
  return "";
}

function normalizeOptions(raw: unknown): Option[] {
  if (!Array.isArray(raw)) return [];
  const out: Option[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    let value = "";
    let label = "";
    if (typeof item === "string" || typeof item === "number") {
      value = String(item);
      label = value;
    } else if (item && typeof item === "object") {
      const row = item as Record<string, unknown>;
      const v = row.value ?? row.id ?? row.key ?? row.name ?? row.volid;
      if (v === null || v === undefined) continue;
      value = String(v);
      const l = row.label ?? row.name ?? row.title ?? v;
      label = String(l ?? value);
    } else {
      continue;
    }
    if (!value || seen.has(value)) continue;
    seen.add(value);
    out.push({ value, label: label || value });
  }
  return out;
}

function storageLabel(storage: unknown): string {
  if (!storage || typeof storage !== "object") return String(storage ?? "");
  const s = storage as { name?: unknown; free?: unknown };
  const name = s.name === null || s.name === undefined ? "" : String(s.name);
  const free = asNumber(s.free);
  return free !== undefined && name ? `${name} (${bytes(free)} free)` : name;
}

function listFromChoices(field: SchemaField, choices: Choices | null): Option[] {
  if (!choices) return [];
  const key = String(field.key ?? "").toLowerCase();
  const format = String(field.format ?? "").toLowerCase();
  const hay = `${key} ${format}`;
  if (/bridge/.test(hay)) return normalizeOptions(choices.bridges);
  if (/(^|[^a-z])usb/.test(key) || /usb/.test(format)) {
    return (Array.isArray(choices.usb) ? choices.usb : []).map((u: { id: string; name: string }) => ({
      value: String(u.id),
      label: u.name ? `${u.name} (${u.id})` : String(u.id),
    }));
  }
  if (/pci/.test(hay)) {
    return (Array.isArray(choices.pci) ? choices.pci : []).map((p: { id: string; name: string }) => ({
      value: String(p.id),
      label: p.name ? `${p.name} (${p.id})` : String(p.id),
    }));
  }
  if (/cpu/.test(hay) && !/cores|units|limit|weight|affinity|numa|flags/.test(hay)) {
    return normalizeOptions(choices.cpu_models);
  }
  if (/storage/.test(hay)) {
    return (Array.isArray(choices.storages) ? choices.storages : []).map((s: { name: string; free: number }) => ({
      value: String(s.name),
      label: storageLabel(s),
    }));
  }
  if (/iso|image|cdrom/.test(hay)) {
    return (Array.isArray(choices.isos) ? choices.isos : []).map((i: { volid: string; name: string }) => ({
      value: String(i.volid),
      label: String(i.name || i.volid.split("/").pop() || i.volid),
    }));
  }
  if (/(^| )(pve-)?node( |$)/.test(hay)) return normalizeOptions(choices.nodes);
  return [];
}

function orderedParts(field: SchemaField): SchemaField[] {
  const parts = Array.isArray(field.parts) ? field.parts : [];
  const first = String(field.default_part ?? "");
  if (!first) return parts;
  return [...parts].sort((a, b) => Number(b.key === first) - Number(a.key === first));
}

function indexedNumbers(values: Values, base: string): number[] {
  const re = new RegExp(`^${escapeRegExp(base)}(\\d+)$`);
  const out: number[] = [];
  for (const key of Object.keys(values)) {
    const m = re.exec(key);
    if (m) out.push(Number(m[1]));
  }
  return out.sort((a, b) => a - b);
}

function nextIndex(numbers: number[]): number {
  const used = new Set(numbers);
  let n = 0;
  while (used.has(n)) n += 1;
  return n;
}

function initialValue(field: SchemaField): Value {
  const type = fieldType(field);
  const fallback = field.default;
  if (type === "boolean") return truthy(fallback);
  if (type === "parts") {
    const rawDefault: unknown = fallback;
    if (isMap(rawDefault)) return { ...rawDefault };
    const out: Record<string, Scalar> = {};
    for (const part of Array.isArray(field.parts) ? field.parts : []) {
      const d = part.default;
      if (d === undefined || d === null || d === "") continue;
      out[part.key] = fieldType(part) === "boolean"
        ? truthy(d)
        : (typeof d === "string" || typeof d === "number" || typeof d === "boolean" ? d : textOf(d));
    }
    return out;
  }
  if (fallback === undefined || fallback === null) return "";
  if (typeof fallback === "string" || typeof fallback === "number" || typeof fallback === "boolean") return fallback;
  return textOf(fallback);
}

function fieldHasError(field: SchemaField, errors: Errors): boolean {
  if (!errors) return false;
  const base = baseKey(field);
  const pattern = new RegExp(`^${escapeRegExp(base)}(?:\\d+)?(?:\\..+)?$`);
  for (const key of Object.keys(errors)) {
    if (!errors[key]) continue;
    if (key === field.key || pattern.test(key) || key.endsWith(`.${base}`)) return true;
  }
  if (Array.isArray(field.parts)) {
    for (const part of field.parts) if (fieldHasError(part, errors)) return true;
  }
  return false;
}

function HelpText({ text, id }: { text: string; id?: string }) {
  const [open, setOpen] = useState(false);
  const full = String(text ?? "").trim();
  if (!full) return null;
  const match = /^([\s\S]*?[.!?])(?:\s+([\s\S]*))?$/.exec(full);
  const first = match ? match[1] : full;
  const rest = match && match[2] ? match[2].trim() : "";
  if (!rest) return <p class="px-f-help" id={id}>{full}</p>;
  return (
    <p class="px-f-help" id={id}>
      {open ? full : first}{" "}
      <button
        type="button"
        class="dk-link px-f-helpmore"
        aria-expanded={open}
        onClick={() => setOpen((on) => !on)}
      >
        {open ? "Less" : "More"}
      </button>
    </p>
  );
}

function FieldEditor({
  field, label, value, onValue, choices, errors, keyName, shortKey,
  disabled, wide = false, showHelp = true, showLocked = true,
}: {
  field: SchemaField;
  label: string;
  value: Value | undefined;
  onValue(next: Value): void;
  choices: Choices | null;
  errors: Errors;
  keyName: string;
  shortKey?: string;
  disabled: boolean;
  wide?: boolean;
  showHelp?: boolean;
  showLocked?: boolean;
}) {
  const uid = useId();
  const type = fieldType(field);
  const locked = showLocked ? lockedOf(field) : "";
  const off = disabled || !!lockedOf(field);
  const error = (keyName && errors[keyName]) || (shortKey && shortKey !== keyName && errors[shortKey]) || "";
  const help = showHelp ? String(field.help ?? "").trim() : "";
  const limit = limitsOf(field);
  const describedBy = [
    help ? `${uid}-help` : "",
    limit ? `${uid}-limits` : "",
    locked ? `${uid}-locked` : "",
    error ? `${uid}-error` : "",
  ].filter(Boolean).join(" ") || undefined;
  const width = wide || isWide(field) ? " px-wide" : "";
  const meta = (
    <>
      {help && <HelpText text={help} id={`${uid}-help`} />}
      {limit && <span class="px-f-limits" id={`${uid}-limits`}>{limit}</span>}
      {locked && <span class="px-f-locked" id={`${uid}-locked`}>{locked}</span>}
      {error && <span class="px-f-error" id={`${uid}-error`} role="alert">{error}</span>}
    </>
  );

  if (type === "parts") {
    const map = isMap(value) ? value : {};
    const parts = orderedParts(field);
    return (
      <div class={`px-f-cell${width}`}>
        <div class="px-field px-f-parts" role="group" aria-label={label} aria-describedby={describedBy}>
          <span class="px-f-legend">{label}</span>
          {parts.length === 0 ? <p class="dk-muted px-f-none">No parts.</p> : (
            <div class="px-f-grid px-f-subgrid">
              {parts.map((part, index) => (
                <FieldEditor
                  key={`${part.key}-${index}`}
                  field={part}
                  label={humanize(part.key)}
                  value={map[part.key]}
                  onValue={(next) => onValue({ ...map, [part.key]: next as Scalar })}
                  choices={choices}
                  errors={errors}
                  keyName={`${keyName}.${part.key}`}
                  shortKey={part.key}
                  disabled={off}
                  wide={isWide(part)}
                />
              ))}
            </div>
          )}
        </div>
        {meta}
      </div>
    );
  }

  if (type === "boolean") {
    const on = value === undefined ? truthy(field.default) : truthy(value);
    return (
      <div class={`px-f-cell${width}`}>
        <Field label={label}>
          <span class="px-f-switchrow">
            <input
              type="checkbox"
              role="switch"
              class="px-f-switch"
              checked={on}
              disabled={off}
              aria-describedby={describedBy}
              aria-invalid={error ? true : undefined}
              onChange={(e) => onValue(e.currentTarget.checked)}
            />
            <span class="px-f-switchword">{on ? "On" : "Off"}</span>
          </span>
        </Field>
        {meta}
      </div>
    );
  }

  const currentText = value === undefined ? textOf(field.default) : textOf(value);
  const explicit = normalizeOptions(field.choices);
  const options = explicit.length > 0 ? explicit : listFromChoices(field, choices);
  const knownType = type === "string" || type === "enum" || type === "integer" || type === "number";
  const asList = knownType && (type === "enum" || options.length > 0);

  if (asList && options.length > 0) {
    const shown = [...options];
    if (currentText && !shown.some((o) => o.value === currentText)) {
      shown.unshift({ value: currentText, label: currentText });
    }
    const blank = !field.required || !currentText;
    return (
      <div class={`px-f-cell${width}`}>
        <Field label={label}>
          <select
            value={currentText}
            disabled={off}
            required={!!field.required && !off}
            aria-describedby={describedBy}
            aria-invalid={error ? true : undefined}
            onChange={(e) => onValue(e.currentTarget.value)}
          >
            {blank && <option value="">{field.required ? "Choose…" : "Not set"}</option>}
            {shown.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
          </select>
        </Field>
        {meta}
      </div>
    );
  }

  const numeric = type === "integer" || type === "number";
  const inputMode = numeric ? (type === "integer" ? "numeric" : "decimal") : undefined;
  const maxLength = asNumber(field.max_length);
  const pattern = typeof field.pattern === "string" && field.pattern ? field.pattern : undefined;
  return (
    <div class={`px-f-cell${width}`}>
      <Field label={label}>
        <input
          type="text"
          value={currentText}
          inputMode={inputMode}
          onInput={(e) => onValue(e.currentTarget.value)}
          disabled={off}
          required={!!field.required && !off}
          maxLength={maxLength}
          pattern={numeric ? undefined : pattern}
          spellcheck={false}
          autoComplete="off"
          aria-describedby={describedBy}
          aria-invalid={error ? true : undefined}
        />
      </Field>
      {meta}
    </div>
  );
}

/** What a new entry starts with: a network card that works, for the rest the server's own defaults. */
export function newEntry(field: SchemaField, index: number, choices: Choices | null): Value {
  const has = (key: string) => (field.parts ?? []).some((part) => part.key === key);
  if (baseKey(field) !== "net" || !has("bridge")) return initialValue(field);
  const first = (choices?.bridges ?? [])[0] as unknown;
  const bridge = typeof first === "string" ? first : String((first as { iface?: string; name?: string } | undefined)?.iface ?? (first as { name?: string } | undefined)?.name ?? "vmbr0");
  return has("model") ? { model: "virtio", bridge } : { name: `eth${index}`, bridge, ip: "dhcp" };
}

function IndexedField({
  field, values, onChange, choices, errors, disabled,
}: {
  field: SchemaField;
  values: Values;
  onChange(next: Values): void;
  choices: Choices | null;
  errors: Errors;
  disabled: boolean;
}) {
  const uid = useId();
  const base = baseKey(field);
  const label = humanize(field.key);
  const locked = lockedOf(field);
  const off = disabled || !!locked;
  const help = String(field.help ?? "").trim();
  const error = errors[field.key] || errors[base] || "";
  const numbers = indexedNumbers(values, base);
  const count = asNumber(field.count);
  const atLimit = count !== undefined && count > 0 && numbers.length >= count;

  function add() {
    if (off || atLimit) return;
    const index = nextIndex(numbers);
    onChange({ ...values, [`${base}${index}`]: newEntry(field, index, choices) });
  }

  function remove(key: string) {
    if (off) return;
    const next: Values = { ...values };
    delete next[key];
    onChange(next);
  }

  return (
    <div class="px-f-cell px-f-indexed px-wide">
      <span class="px-f-legend">{label}</span>
      {help && <HelpText text={help} id={`${uid}-help`} />}
      {locked && <span class="px-f-locked">{locked}</span>}
      {error && <span class="px-f-error" role="alert">{error}</span>}
      {numbers.length === 0 && <p class="dk-muted px-f-none">None yet.</p>}
      <div class="px-f-list">
        {numbers.map((number) => {
          const key = `${base}${number}`;
          const entryLabel = `${humanize(base)} ${number}`;
          return (
            <div class="px-f-entry" key={key}>
              <div class="px-f-entrymain">
                <FieldEditor
                  field={field}
                  label={entryLabel}
                  value={values[key]}
                  onValue={(next) => onChange({ ...values, [key]: next })}
                  choices={choices}
                  errors={errors}
                  keyName={key}
                  shortKey={key}
                  disabled={off}
                  wide={fieldType(field) === "parts"}
                  showHelp={false}
                  showLocked={false}
                />
              </div>
              <button
                type="button"
                class="dk-btn px-f-remove"
                disabled={off}
                aria-label={`Remove ${entryLabel}`}
                onClick={() => remove(key)}
              >
                Remove
              </button>
            </div>
          );
        })}
      </div>
      <div class="px-f-addrow">
        <button
          type="button"
          class="dk-btn px-f-add"
          disabled={off || atLimit}
          aria-label={`Add ${label}`}
          onClick={add}
        >
          + Add
        </button>
        {atLimit && count !== undefined && <span class="dk-muted">Up to {count}.</span>}
      </div>
    </div>
  );
}

export function SchemaForm({
  fields, values, onChange, choices, errors, disabled = false,
}: {
  fields: SchemaField[];
  values: Values;
  onChange(next: Values): void;
  choices: Choices | null;
  errors?: Record<string, string>;
  disabled?: boolean;
}) {
  const errs: Errors = errors ?? {};
  const list = Array.isArray(fields) ? fields : [];
  const ordered = [...list].sort((a, b) => groupRank(a) - groupRank(b));
  const primary = ordered.filter((field) => FIRST_GROUPS.has(String(field.group ?? "other")));
  const rest = ordered.filter((field) => !FIRST_GROUPS.has(String(field.group ?? "other")));
  let basic: SchemaField[];
  let more: SchemaField[];
  if (primary.length === 0) {
    basic = ordered.slice(0, Math.min(4, ordered.length));
    more = ordered.slice(basic.length);
  } else if (primary.length > MAX_OPEN) {
    basic = primary.slice(0, MAX_OPEN);
    more = [...primary.slice(MAX_OPEN), ...rest];
  } else {
    basic = primary;
    more = rest;
  }
  const moreHasError = more.some((field) => fieldHasError(field, errs));

  function renderField(field: SchemaField, index: number) {
    if (field.indexed) {
      return (
        <IndexedField
          key={`${field.key}-${index}`}
          field={field}
          values={values}
          onChange={onChange}
          choices={choices}
          errors={errs}
          disabled={disabled}
        />
      );
    }
    return (
      <FieldEditor
        key={`${field.key}-${index}`}
        field={field}
        label={humanize(field.key)}
        value={values[field.key]}
        onValue={(next) => onChange({ ...values, [field.key]: next })}
        choices={choices}
        errors={errs}
        keyName={field.key}
        shortKey={field.key}
        disabled={disabled}
        wide={isWide(field)}
      />
    );
  }

  return (
    <div class="px-f-form">
      {basic.length > 0 && <div class="px-f-grid">{basic.map(renderField)}</div>}
      {more.length > 0 && (
        <details class="px-more" open={moreHasError || undefined}>
          <summary>More options</summary>
          <div class="px-f-grid px-f-moregrid">{more.map(renderField)}</div>
        </details>
      )}
    </div>
  );
}
