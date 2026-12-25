// Making a Proxmox template is permanent; the guest's name is the confirmation.
import { useEffect, useState } from "preact/hooks";
import { call } from "../../api";
import { ask } from "../../modal";
import { failText } from "../../crash";
import { Field, Status } from "./bits";
import type { GuestRef } from "./data";
import { usePveHostJobs } from "./data";
import { checkValues, SchemaForm, useSchema, type Field as FormField, type Values } from "./form";

function fieldDefault(field: FormField): string | number | boolean {
  if (typeof field.default === "string" || typeof field.default === "number" || typeof field.default === "boolean") return field.default;
  return field.type === "boolean" ? false : "";
}

export function ConvertForm({ g, close, onDone }: { g: GuestRef; close: () => void; onDone?: () => void }) {
  const [typed, setTyped] = useState("");
  const [params, setParams] = useState<Values>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [jobId, setJobId] = useState("");
  const [jobNote, setJobNote] = useState("");
  const schema = useSchema(g.hostId, g.kind === "qemu" ? "qemu" : "lxc");
  const fields = schema.schema?.actions.find((a: { id: string; params: FormField[] }) => a.id === "template")?.params || [];
  const jobs = usePveHostJobs(g.hostId, () => onDone?.());

  useEffect(() => {
    const next: Values = {};
    for (const field of fields) if (!field.locked) next[field.key] = fieldDefault(field);
    setParams(next);
  }, [schema.schema]);

  useEffect(() => {
    if (!jobId) return;
    const job = jobs.find((item) => item.id === jobId);
    if (!job) return;
    if (job.state === "done") {
      setJobNote("");
      close();
      onDone?.();
    } else if (job.state === "failed") {
      setError(job.detail || "Making the template failed.");
      setJobNote("");
      setBusy(false);
    } else {
      setJobNote(job.detail || "Making the template. This window will close when it finishes.");
    }
  }, [jobs, jobId]);

  const errors = checkValues(fields, params);

  async function submit(e: Event) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const r = await call<{ job?: string | { id?: string } }>("proxmox.action", {
        host_id: g.hostId,
        node: g.node,
        kind: g.kind,
        vmid: g.vmid,
        action: "template",
        params,
        confirm: typed.trim(),
      });
      const id = typeof r.job === "string" ? r.job : r.job?.id || "";
      if (id) {
        setJobId(id);
        setJobNote("Making the template. This window will close when it finishes.");
      } else {
        close();
        onDone?.();
      }
    } catch (e) {
      setError(failText(e));
      setBusy(false);
    }
  }

  return (
    <form class="dk-form" onSubmit={(e) => void submit(e)}>
      <p class="px-warn">A template cannot be changed back into an ordinary guest. This cannot be undone.</p>
      {schema.error && <p class="dk-err" role="alert">{schema.error}</p>}
      {fields.length > 0 && (
        <SchemaForm fields={fields} values={params} onChange={setParams} choices={null} errors={errors} disabled={busy} />
      )}
      <Field label={`Type ${g.name} to confirm`}>
        <input value={typed} onInput={(e) => setTyped(e.currentTarget.value)} autoComplete="off" spellcheck={false} placeholder={g.name} />
      </Field>
      <Status error={error} note={jobNote} />
      <div class="dk-actions">
        <button type="submit" class="dk-btn danger" disabled={busy || typed.trim() !== g.name || Object.keys(errors).length > 0}>
          {busy ? (jobId ? "Making template…" : "Starting…") : "Make template"}
        </button>
        <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function openConvert(g: GuestRef, onDone?: () => void) {
  void ask<void>(`Make ${g.name} a template`, (close) => (
    <ConvertForm g={g} close={() => close()} onDone={onDone} />
  ), true);
}

export const openTemplate = openConvert;
