// Moving a guest to another Proxmox node, including the live migration choice where offered.
import { useEffect, useState } from "preact/hooks";
import { call } from "../../api";
import { ask } from "../../modal";
import { failText } from "../../crash";
import { Field, Status } from "./bits";
import type { GuestRef } from "./data";
import { usePveHostJobs } from "./data";
import { checkValues, setOnly, SchemaForm, useChoices, useSchema, type Field as FormField, type Values } from "./form";

function fieldDefault(field: FormField): string | number | boolean {
  if (typeof field.default === "string" || typeof field.default === "number" || typeof field.default === "boolean") return field.default;
  return field.type === "boolean" ? false : "";
}

function nodeName(row: unknown): string {
  if (typeof row === "string") return row;
  if (!row || typeof row !== "object") return "";
  const x = row as { node?: string; name?: string };
  return x.node || x.name || "";
}

function MigrateForm({ g, close, onDone }: { g: GuestRef; close: () => void; onDone?: () => void }) {
  const choices = useChoices(g.hostId, g.node);
  const schema = useSchema(g.hostId, g.kind === "qemu" ? "qemu" : "lxc");
  const [target, setTarget] = useState("");
  const [params, setParams] = useState<Values>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [jobId, setJobId] = useState("");
  const [jobNote, setJobNote] = useState("");

  const rows = (choices.choices?.nodes as unknown[] | undefined) || [];
  const nodes = [...new Set([g.node, ...rows.map(nodeName).filter(Boolean)])];
  const targets = nodes.filter((node) => node !== g.node);

  useEffect(() => {
    setTarget((old) => old && targets.includes(old) ? old : targets[0] || "");
  }, [choices.choices, g.node]);

  const fields = schema.schema?.actions.find((a: { id: string; params: FormField[] }) => a.id === "migrate")?.params || [];
  const extraFields = fields.filter((f: FormField) => !["target", "node"].includes(f.key));
  const jobs = usePveHostJobs(g.hostId, () => onDone?.());
  useEffect(() => {
    const next: Values = {};
    for (const field of extraFields) if (!field.locked) next[field.key] = fieldDefault(field);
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
      setError(job.detail || "Moving the guest failed.");
      setJobNote("");
      setBusy(false);
    } else {
      setJobNote(job.detail || "Moving the guest. This window will close when it finishes.");
    }
  }, [jobs, jobId]);

  const errors = checkValues(extraFields, params);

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
        action: "migrate",
        params: { target, ...setOnly(extraFields, params) },
        confirm: "",
      });
      const id = typeof r.job === "string" ? r.job : r.job?.id || "";
      if (id) {
        setJobId(id);
        setJobNote("Moving the guest. This window will close when it finishes.");
      } else {
        close();
        onDone?.();
      }
    } catch (e) {
      setError(failText(e));
      setBusy(false);
    }
  }

  if (choices.choices && targets.length === 0) {
    return (
      <div class="dk-form">
        <p>This guest cannot be moved because this cluster lists no other node. It is only on <strong>{g.node}</strong>.</p>
        <div class="dk-actions"><button type="button" class="dk-btn" onClick={close}>Close</button></div>
      </div>
    );
  }

  return (
    <form class="dk-form" onSubmit={(e) => void submit(e)}>
      {choices.error && <p class="dk-err" role="alert">{choices.error}</p>}
      {schema.error && <p class="dk-err" role="alert">{schema.error}</p>}
      {!choices.choices && !choices.error && <p class="dk-muted" role="status">Reading the cluster nodes…</p>}
      {targets.length > 0 && (
        <Field label="Destination node">
          <select value={target} onChange={(e) => setTarget(e.currentTarget.value)} disabled={busy}>
            {targets.map((node) => <option key={node} value={node}>{node}</option>)}
          </select>
        </Field>
      )}
      {extraFields.length > 0 && (
        <SchemaForm fields={extraFields} values={params} onChange={setParams} choices={choices.choices} errors={errors} disabled={busy} />
      )}
      <Status error={error} note={jobNote} />
      <div class="dk-actions">
        <button type="submit" class="dk-btn primary" disabled={busy || !target || Object.keys(errors).length > 0}>
          {busy ? (jobId ? "Moving…" : "Starting…") : "Move guest"}
        </button>
        <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function openMigrate(g: GuestRef, onDone?: () => void) {
  void ask<void>(`Move ${g.name} to another node`, (close) => (
    <MigrateForm g={g} close={() => close()} onDone={onDone} />
  ), true);
}
