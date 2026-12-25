import type { Field, Values } from "./types";

function missing(value: unknown): boolean {
  return value === undefined || value === null || (typeof value === "string" && value.trim() === "");
}

function numberValue(value: unknown): number | null {
  if (typeof value === "number") return Number.isFinite(value) ? value : null;
  if (typeof value === "string" && value.trim() !== "" && /^[-+]?(?:\d+|\d*\.\d+)$/.test(value.trim())) {
    const n = Number(value);
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

function integerValue(value: unknown): number | null {
  const n = numberValue(value);
  return n !== null && Number.isInteger(n) ? n : null;
}

function booleanValue(value: unknown): boolean | null {
  if (typeof value === "boolean") return value;
  if (typeof value === "string") {
    const s = value.trim().toLowerCase();
    if (["true", "1", "yes", "on"].includes(s)) return true;
    if (["false", "0", "no", "off"].includes(s)) return false;
  }
  if (value === 1) return true;
  if (value === 0) return false;
  return null;
}

function plainName(field: Field): string {
  return field.key.replace(/[_-]+/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

function setError(errors: Record<string, string>, key: string, text: string) {
  if (!errors[key]) errors[key] = text;
}

export function checkValues(fields: Field[], values: Values): Record<string, string> {
  const errors: Record<string, string> = {};

  function checkField(field: Field, value: unknown, key: string) {
    if (missing(value)) {
      if (field.required) setError(errors, key, `${plainName(field)} is required.`);
      return;
    }

    if (field.type === "parts") {
      if (typeof value !== "object" || Array.isArray(value)) {
        setError(errors, key, `${plainName(field)} must be made of parts.`);
        return;
      }
      const parts = value as Record<string, unknown>;
      for (const part of field.parts ?? []) {
        checkField(part, parts[part.key], part.key);
      }
      return;
    }

    if (field.type === "string" || field.type === "enum") {
      if (typeof value !== "string" && typeof value !== "number" && typeof value !== "boolean") {
        setError(errors, key, `${plainName(field)} must be text.`);
        return;
      }
      const text = String(value);
      if (field.max_length != null && text.length > field.max_length) {
        setError(errors, key, `${plainName(field)} must be no more than ${field.max_length} characters.`);
      }
      if (field.pattern) {
        try {
          if (!new RegExp(`^(?:${field.pattern.replace(/\\Z/g, "$")})$`).test(text)) {
            setError(errors, key, `${plainName(field)} has the wrong format.`);
          }
        } catch {
          // A pattern the browser cannot use is skipped.
        }
      }
      if (field.type === "enum" && field.choices?.length) {
        const allowed = field.choices.some((choice) => String(choice) === text);
        if (!allowed) setError(errors, key, `${plainName(field)} must be one of the offered choices.`);
      }
      return;
    }

    if (field.type === "integer") {
      const n = integerValue(value);
      if (n === null) {
        setError(errors, key, `${plainName(field)} must be a whole number.`);
        return;
      }
      if (field.min != null && n < field.min) {
        setError(errors, key, `${plainName(field)} must be at least ${field.min}.`);
      }
      if (field.max != null && n > field.max) {
        setError(errors, key, `${plainName(field)} must be no more than ${field.max}.`);
      }
      return;
    }

    if (field.type === "number") {
      const n = numberValue(value);
      if (n === null) {
        setError(errors, key, `${plainName(field)} must be a number.`);
        return;
      }
      if (field.min != null && n < field.min) {
        setError(errors, key, `${plainName(field)} must be at least ${field.min}.`);
      }
      if (field.max != null && n > field.max) {
        setError(errors, key, `${plainName(field)} must be no more than ${field.max}.`);
      }
      return;
    }

    if (field.type === "boolean" && booleanValue(value) === null) {
      setError(errors, key, `${plainName(field)} must be true or false.`);
    }
  }

  for (const field of fields) {
    if (!field.indexed) checkField(field, values[field.key], field.key);
    else for (const key of Object.keys(values)) if (key.startsWith(field.key) && /^\d+$/.test(key.slice(field.key.length))) checkField(field, values[key], key);
  }
  return errors;
}

const plain = (value: unknown) => (value === true ? "1" : value === false ? "0" : String(value ?? ""));

/** The values to send: not the empty ones, and not those that only say what Proxmox does anyway. */
export function setOnly(fields: Field[], values: Values): Values {
  const out: Values = {};
  for (const [key, value] of Object.entries(values)) {
    const field = fields.find((f) => f.key === key);
    if (value === "" || value === undefined || value === null || field?.locked) continue;
    if (field && !field.required && plain(value) === (field.default == null && field.type === "boolean" ? "0" : plain(field.default))) continue;
    out[key] = value;
  }
  return out;
}
