// The AI audit: a read-only look at every server when asked. What it found, and the ones before.
import { useEffect, useState } from "preact/hooks";
import { call, read } from "../../api";
import { ago } from "../../format";
import { usePoll } from "../../poll";
import { Bar } from "../../progress";
import { loadJobs, useJob } from "../../store";
import type { Tone } from "../../types";
import { Skeleton } from "../../ui";
import { errMessage } from "../network/common";
import { countWords } from "./bits";

function download(name: string, text: string, mime: string) {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

const when = (ts: number) => (ts ? new Date(ts * 1000).toLocaleString() : "");

type Finding = { severity: string; title: string; why: string; fix_text: string; evidence: string; fix: { label: string; href: string } };
type Report = { id: string; created: number; trigger: string; model: string; status: string; summary: string; warning?: string; findings: Finding[]; cost: number | null };
type Past = { id: string; created: number; trigger: string; status: string; counts: Record<string, number> };
type AuditView = { report: Report | null; history: Past[]; settings: { nightly?: boolean }; running: boolean };
type AuditStatus = { status: string; running: boolean; report_id: string; progress: { name?: string }[]; note: string };

const TONE: Record<string, Tone> = { critical: "bad", warning: "warn", info: "idle" };

export function Audit({ ask }: { ask: ((question: string) => void) | null }) {
  const job = useJob("ai_audit");
  const [view, setView] = useState<AuditView | null>(null);
  const [open, setOpen] = useState<Report | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<AuditStatus | null>(null);
  const running = status?.running ?? job?.running ?? false;
  const tell = (e: unknown) => setErr(errMessage(e));
  async function refreshStatus() {
    try {
      setStatus(await read<AuditStatus>("ai.audit_status"));
    } catch (e) {
      tell(e);
    }
  }
  useEffect(() => {
    void refreshStatus();
  }, []);
  usePoll(refreshStatus, running, 2500, false);
  useEffect(() => {
    read<AuditView>("ai.audit_view").then((v) => (setView(v), setErr("")), tell); // again when a running one ends
  }, [running, job?.report_id]);
  async function start() {
    setBusy(true);
    setErr("");
    setOpen(null);
    try {
      await call("ai.start_audit");
      await loadJobs();
    } catch (e) {
      tell(e);
    } finally {
      setBusy(false);
    }
  }
  const show = (id: string) => read<{ report: Report }>("ai.report", { id }).then((r) => setOpen(r.report), tell);
  const markdown = (id: string) => read<{ filename: string; markdown: string }>("ai.report_markdown", { id }).then((r) => download(r.filename, r.markdown, "text/markdown"), tell);
  // A failed audit says nothing about the servers: keep showing the last one that worked.
  const good = view?.history.find((h) => h.status === "ok");
  const failed = view?.report && view.report.status !== "ok" ? view.report : null;
  useEffect(() => {
    if (failed && good && !open) void show(good.id);
  }, [failed?.id, good?.id]);
  const r = open ?? (failed ? null : view?.report) ?? null;
  return (
    <section class="pn" aria-labelledby="audit">
      <div class="pn-h">
        <h2 id="audit">Audit</h2>
        {!running && <button type="button" class="bt" disabled={busy || !ask} onClick={() => void start()}>Run now</button>}
      </div>
      {err && <p class="pad error" role="alert">{err}</p>}
      {!view && !err && <Skeleton rows={5} label="Reading the last audit" />}
      {running && (
        <div class="pad flow" role="status">
          <p class="s">
            Looking at every server:{" "}
            {status?.progress.at(-1)?.name?.replace(/_/g, " ") ||
              job?.steps.at(-1)?.name.replace(/_/g, " ") ||
              status?.note ||
              "starting"}
          </p>
          <Bar share={null} label="Audit" />
        </div>
      )}
      {failed && !running && <p class="pad s">The last one did not finish: {failed.warning || failed.summary}</p>}
      {view && !r && !running && !failed && <p class="pad s">An audit looks at every server and tells you what to fix. {view.settings.nightly ? "The morning summary sends a short update each day." : <a href="/app/settings/integrations/ai">Turn on the morning summary</a>}</p>}
      {r && (
        <>
          <p class="pad s">{ago(r.created)}: {countWords(Object.fromEntries(Object.keys(TONE).map((k) => [k, r.findings.filter((f) => f.severity === k).length])))}</p>
          <ul class="rows audit">
            {r.findings.map((f, i) => (
              <li key={`${r.id}${i}`}>
                <details>
                  <summary><span class={`sevdot ${TONE[f.severity] ?? "idle"}`} aria-hidden="true" /><span class="two"><strong>{f.title}</strong><small><span class="sr-only">{f.severity}: </span>{f.why}</small></span></summary>
                  <p>{f.fix_text}</p>
                  <p class="s">{f.evidence}</p>
                  <div class="btn-row">
                    <a class="bt" href={f.fix.href}>Open {f.fix.label}</a>
                    {ask && <button type="button" class="bt" onClick={() => ask(`Tell me more about this, and what to do: ${f.title}`)}>Ask about this</button>}
                  </div>
                </details>
              </li>
            ))}
          </ul>
          <details class="mt">
            <summary>What it wrote, and earlier audits</summary>
            <p class="pad">{r.summary}</p>
            <p class="pad s">{when(r.created)}, {r.model}{r.cost != null && `, about $${r.cost.toFixed(4)}`}. <button type="button" class="linkish" onClick={() => void markdown(r.id)}>Download</button></p>
            <ul class="rows">
              {view?.history.filter((h) => h.id !== r.id).slice(0, 14).map((h) => (
                <li key={h.id}>
                  <span class="two"><strong>{when(h.created)}</strong><small>{h.status === "ok" ? countWords(h.counts) : "did not finish"}</small></span>
                  <button type="button" class="bt" aria-label={`Open the audit of ${when(h.created)}`} onClick={() => void show(h.id)}>Open</button>
                </li>
              ))}
            </ul>
          </details>
        </>
      )}
    </section>
  );
}
