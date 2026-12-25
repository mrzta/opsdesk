// Regenerate the cloud-init disk and configuration for a guest.
import { useEffect, useState } from "preact/hooks";
import { call } from "../../api";
import { ask } from "../../modal";
import { failText } from "../../crash";
import { Status } from "./bits";
import type { GuestRef } from "./data";
import { usePveHostJobs } from "./data";
import { checkValues, SchemaForm, useSchema, type Field as FormField, type Values } from "./form";

function fieldDefault(field: FormField): string | number | boolean {
  if (typeof field.default === "string" || typeof field.default === "number" || typeof field.default === "boolean") return field.default;
  return field.type === "boolean" ? false : "";
}

function CloudinitForm({ g, close, onDone }: { g: GuestRef; close: () => void; onDone?: () => void }) {
  const schema = useSchema(g.hostId, g.kind === "qemu" ? "qemu" : "lxc");
  const [params, setParams] = useState<Values>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [jobId, setJobId] = useState("");
  const [jobNote, setJobNote] = useState("");
  const fields = schema.schema?.actions.find((a: { id: string; params: FormField[] }) => a.id === "cloudinit_regenerate")?.params || [];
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
      setError(job.detail || "Regenerating cloud-init failed.");
      setJobNote("");
      setBusy(false);
    } else {
      setJobNote(job.detail || "Regenerating cloud-init. This window will close when it finishes.");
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
        action: "cloudinit_regenerate",
        params,
        confirm: "",
      });
      const id = typeof r.job === "string" ? r.job : r.job?.id || "";
      if (id) {
        setJobId(id);
        setJobNote("Regenerating cloud-init. This window will close when it finishes.");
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
      <p>Regenerate {g.name}'s cloud-init media from its current Proxmox settings.</p>
      {schema.error && <p class="dk-err" role="alert">{schema.error}</p>}
      {fields.length > 0 && (
        <SchemaForm fields={fields} values={params} onChange={setParams} choices={null} errors={errors} disabled={busy} />
      )}
      <Status error={error} note={jobNote} />
      <div class="dk-actions">
        <button type="submit" class="dk-btn primary" disabled={busy || Object.keys(errors).length > 0}>
          {busy ? (jobId ? "Regenerating…" : "Starting…") : "Regenerate"}
        </button>
        <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function openCloudinit(g: GuestRef, onDone?: () => void) {
  void ask<void>(`Regenerate cloud-init for ${g.name}`, (close) => (
    <CloudinitForm g={g} close={() => close()} onDone={onDone} />
  ), true);
}

export const openCloudinitRegenerate = openCloudinit;
