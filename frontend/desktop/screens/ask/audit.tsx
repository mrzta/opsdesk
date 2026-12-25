// The AI audit in the Ask screen: run it, read what it found, and open the audits before.
import { useEffect, useState } from "preact/hooks";
import { call, read, saveText } from "../../../src/api";
import { ago } from "../../../src/format";
import { usePoll } from "../../../src/poll";
import { loadJobs, useJob } from "../../../src/store";
import { countWords } from "../../../src/views/ask/bits";
import { errText } from "../../pieces";

type Finding = { severity: string; title: string; why: string; fix_text: string; evidence: string; fix: { label: string; href: string } };
type Report = { id: string; created: number; trigger: string; model: string; status: string; summary: string; warning?: string; findings: Finding[]; cost: number | null };
type Past = { id: string; created: number; trigger: string; status: string; counts: Record<string, number> };
type View = { report: Report | null; history: Past[]; settings: { nightly?: boolean } };
type AuditStatus = { status: string; running: boolean; report_id: string; progress: { name?: string }[]; note: string };

const TONE: Record<string, string> = { critical: "bad", warning: "warn", info: "idle" };
const RANK: Record<string, number> = { critical: 0, warning: 1, info: 2 };
const when = (ts: number) => (ts ? new Date(ts * 1000).toLocaleString() : "");
const counts = (findings: Finding[]) =>
  countWords(Object.fromEntries(Object.keys(TONE).map((k) => [k, findings.filter((f) => f.severity === k).length])));

export function Audit({ ready, onAsk }: { ready: boolean; onAsk: (question: string) => void }) {
  const job = useJob("ai_audit");
  const [view, setView] = useState<View | null>(null);
  const [open, setOpen] = useState<Report | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<AuditStatus | null>(null);
  const running = status?.running ?? job?.running ?? false;

  async function refreshStatus() {
    try {
      setStatus(await read<AuditStatus>("ai.audit_status"));
    } catch (e) {
      setErr(errText(e));
    }
  }
  useEffect(() => {
    void refreshStatus();
  }, []);
  usePoll(refreshStatus, running, 2500, false);

  useEffect(() => {
    read<View>("ai.audit_view").then((v) => (setView(v), setErr("")), (e) => setErr(errText(e)));
  }, [running, job?.report_id]);

  async function start() {
    setBusy(true);
    setErr("");
    setOpen(null);
    try {
      await call("ai.start_audit");
      await loadJobs();
      await refreshStatus();
    } catch (e) {
      setErr(errText(e));
    } finally {
      setBusy(false);
    }
  }

  const show = (id: string) =>
    read<{ report: Report }>("ai.report", { id }).then((r) => setOpen(r.report), (e) => setErr(errText(e)));
  const save = (id: string) =>
    read<{ filename: string; markdown: string }>("ai.report_markdown", { id }).then(
      (r) => saveText(r.filename, r.markdown, "text/markdown"),
      (e) => setErr(errText(e)),
    );

  // A failed audit says nothing about the servers: keep showing the last one that worked.
  const good = view?.history.find((h) => h.status === "ok");
  const failed = view?.report && view.report.status !== "ok" ? view.report : null;
  useEffect(() => {
    if (failed && good && !open) void show(good.id);
  }, [failed?.id, good?.id]);
  const report = open ?? (failed ? null : view?.report) ?? null;

  return (
    <section class="ak-sec ak-audit" aria-labelledby="ak-audit">
      <header class="ak-sechead">
        <h3 id="ak-audit">Audit</h3>
        {!running && (
          <button type="button" class="dk-btn" disabled={busy || !ready} onClick={() => void start()}>
            {busy ? "Starting…" : "Run now"}
          </button>
        )}
      </header>
      {err && <p class="ak-err" role="alert">{err}</p>}
      {!view && !err && <p class="ak-muted" role="status">Reading the last audit…</p>}
      {running && (
        <div class="ak-auditrun" role="status">
          <p>
            Looking at every server:{" "}
            {status?.progress.at(-1)?.name?.replace(/_/g, " ") ||
              job?.steps.at(-1)?.name.replace(/_/g, " ") ||
              status?.note ||
              "starting"}
          </p>
          <span class="ak-bar" aria-hidden="true" />
        </div>
      )}
      {failed && !running && <p class="ak-muted">The last one did not finish: {failed.warning || failed.summary}</p>}
      {view && !report && !running && !failed && (
        <p class="ak-muted">
          An audit looks at every server and tells you what to fix.{" "}
          {view.settings.nightly ? (
            "The morning summary sends a short update each day."
          ) : (
            <a class="dk-link" href="/app/settings/integrations/ai">Turn on the morning summary</a>
          )}
        </p>
      )}
      {report && (
        <>
          <p class="ak-muted">{ago(report.created)}: {counts(report.findings)}</p>
          {report.findings.length === 0 && <p class="ak-muted">Nothing was found wrong.</p>}
          <ul class="ak-findings">
            {[...report.findings].sort((a, b) => (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9)).map((f, i) => (
              <li key={`${report.id}${i}`}>
                <details class="ak-finding">
                  <summary>
                    <span class={`ak-dot ${TONE[f.severity] ?? "idle"}`} aria-hidden="true" />
                    <span class="ak-findtext">
                      <strong title={f.title}>{f.title}</strong>
                    </span>
                  </summary>
                  <div class="ak-findbody">
                    <p><span class="ak-sr">{f.severity}: </span>{f.why}</p>
                    <p>{f.fix_text}</p>
                    <p class="ak-muted">{f.evidence}</p>
                    <div class="ak-row">
                      <a class="dk-link" href={f.fix.href}>Open {f.fix.label}</a>
                      {ready && (
                        <button type="button" class="dk-link" onClick={() => onAsk(`Tell me more about this, and what to do: ${f.title}`)}>
                          Ask about this
                        </button>
                      )}
                    </div>
                  </div>
                </details>
              </li>
            ))}
          </ul>
          <details class="ak-more">
            <summary>What it wrote, and earlier audits</summary>
            <p class="ak-summary">{report.summary}</p>
            <p class="ak-muted">
              {when(report.created)}, {report.model}
              {report.cost != null && `, about $${report.cost.toFixed(4)}`}.{" "}
              <button type="button" class="dk-link" onClick={() => void save(report.id)}>Download</button>
            </p>
            <ul class="ak-history">
              {view?.history.filter((h) => h.id !== report.id).slice(0, 14).map((h) => (
                <li key={h.id} class="ak-hrow">
                  <span class="ak-htext">
                    <strong>{when(h.created)}</strong>
                    <small>{h.status === "ok" ? countWords(h.counts) : "did not finish"}</small>
                  </span>
                  <button type="button" class="dk-link" aria-label={`Open the audit of ${when(h.created)}`} onClick={() => void show(h.id)}>Open</button>
                </li>
              ))}
            </ul>
          </details>
        </>
      )}
    </section>
  );
}
