// Detail view for a single backup plan: status, actions, facts, and its copies.
import { ArrowLeft, MoreHorizontal } from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import { call, read } from "../../api";
import { ago } from "../../format";
import { ask } from "../../modal";
import { navigate } from "../../router";
import { PopMenu, type MenuAt } from "../files/menu";
import {
  activeRunFor,
  backupErr,
  fmtKeep,
  fmtNext,
  fmtSchedule,
  fmtSize,
  fmtTime,
  kindShort,
  lastTestText,
  loadBackups,
  pct,
  planStateInfo,
  planWhat,
} from "./data";
import { openPlanForm } from "./plan-modal";
import { downloadOpsdeskCopy, openRestoreModal } from "./restore-modal";
import type { CopiesResult, CopyItem, MessageResult, Place, Plan, Run } from "./types";

function RemovePlanDialog({ plan, close }: { plan: Plan; close: (ok?: boolean) => void }) {
  const [delCopies, setDelCopies] = useState(false);
  const [confirmName, setConfirmName] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  async function submit(e: Event) {
    e.preventDefault();
    if (delCopies && confirmName.trim() !== plan.name) {
      setErr(`Type "${plan.name}" to delete its copies.`);
      return;
    }
    setBusy(true);
    setErr("");
    try {
      await call<MessageResult>("backup_plans.remove", {
        id: plan.id,
        delete_copies: delCopies,
        confirm: delCopies ? confirmName.trim() : "",
      });
      await loadBackups();
      close(true);
    } catch (e2) {
      setErr(backupErr(e2));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form class="bk-form bk-form-mid" onSubmit={submit}>
      <p>Remove the backup plan <strong>{plan.name}</strong> from OpsDesk.</p>
      {err && <p class="bk-err" role="alert">{err}</p>}
      <label class="bk-key-tick">
        <input
          type="checkbox"
          checked={delCopies}
          disabled={busy}
          onChange={(e) => setDelCopies(e.currentTarget.checked)}
        />
        <span>Also delete all saved copies from the place</span>
      </label>
      {delCopies && (
        <div class="bk-badbox" role="alert">
          <p><strong>This deletes every saved copy permanently.</strong></p>
          <label class="field">
            <span>Type <strong>{plan.name}</strong> to confirm</span>
            <input
              type="text"
              value={confirmName}
              onInput={(e) => setConfirmName(e.currentTarget.value)}
              autoComplete="off"
              disabled={busy}
            />
          </label>
        </div>
      )}
      <div class="bk-actions">
        <button type="button" class="bt" disabled={busy} onClick={() => close()}>Cancel</button>
        <button
          type="submit"
          class={delCopies ? "btn danger" : "btn"}
          disabled={busy || (delCopies && confirmName.trim() !== plan.name)}
        >
          {busy ? "Removing…" : "Remove"}
        </button>
      </div>
    </form>
  );
}

export function PlanDetail({
  plan,
  places,
  running,
  keySaved,
}: {
  plan: Plan;
  places: Place[];
  running: Run[];
  keySaved: boolean;
}) {
  const [copies, setCopies] = useState<CopyItem[] | null>(null);
  const [copiesErr, setCopiesErr] = useState("");
  const [busyAct, setBusyAct] = useState("");
  const [actErr, setActErr] = useState("");
  const [actNote, setActNote] = useState("");
  const [menu, setMenu] = useState<MenuAt | null>(null);
  const [dlCopy, setDlCopy] = useState("");

  const place = places.find((pl) => pl.id === plan.place_id);
  const active = activeRunFor(plan, running);
  const info = planStateInfo(plan, running);

  function loadCopies() {
    let alive = true;
    setCopiesErr("");
    read<CopiesResult>("backup_plans.copies", { id: plan.id }).then(
      (r) => {
        if (!alive) return;
        const sorted = [...r.copies].sort((a, b) => b.time - a.time);
        setCopies(sorted);
      },
      (e) => {
        if (!alive) return;
        setCopies([]);
        setCopiesErr(backupErr(e));
      },
    );
    return () => {
      alive = false;
    };
  }

  useEffect(() => {
    setCopies(null);
    setActErr("");
    setActNote("");
    return loadCopies();
  }, [plan.id, plan.last_ok, plan.copies]);

  async function runAction(key: string, fn: () => Promise<MessageResult>) {
    setBusyAct(key);
    setActErr("");
    setActNote("");
    try {
      const r = await fn();
      setActNote(r.message || "Done.");
      await loadBackups();
    } catch (e) {
      setActErr(backupErr(e));
    } finally {
      setBusyAct("");
    }
  }

  function openMenu(e: MouseEvent) {
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    setMenu({
      x: r.right - 200,
      y: r.bottom + 4,
      title: plan.name,
      items: [
        {
          label: "Change",
          off: !!busyAct,
          run: () => void openPlanForm({ places, editing: plan }),
        },
        {
          label: plan.paused ? "Resume" : "Pause",
          off: !!busyAct,
          run: () =>
            void runAction("pause", () =>
              call<MessageResult>("backup_plans.pause", { id: plan.id, paused: !plan.paused }),
            ),
        },
        {
          label: "Test now",
          off: !!busyAct || !!active || !keySaved,
          run: () =>
            void runAction("check", () =>
              call<MessageResult>("backup_plans.check", { id: plan.id }),
            ),
        },
        null,
        {
          label: "Remove",
          danger: true,
          off: !!busyAct || !!active,
          run: async () => {
            const removed = await ask<boolean>(`Remove ${plan.name}?`, (close) => (
              <RemovePlanDialog plan={plan} close={close} />
            ));
            if (removed) navigate("/backups");
          },
        },
      ],
    });
  }

  async function dlOne(copyId: string) {
    setDlCopy(copyId);
    setActErr("");
    try {
      await downloadOpsdeskCopy(plan.id, copyId);
    } catch (e) {
      setActErr(backupErr(e));
    } finally {
      setDlCopy("");
    }
  }

  const progressPct = info.progress ? pct(info.progress.done, info.progress.total) : 0;

  return (
    <div class="bk-detail">
      <a class="ph-back bk-back" href="/app/backups">
        <ArrowLeft size={14} aria-hidden="true" />
        <span>All backups</span>
      </a>

      <header class="bk-dhead">
        <div class="bk-dhead-name">
          <h2>{plan.name}</h2>
          <p class="bk-dhead-sub">
            {plan.kind === "opsdesk" ? planWhat(plan) : `${kindShort(plan.kind)} · ${planWhat(plan)}`}
          </p>
        </div>
        <div class="bk-dhead-acts">
          {active ? (
            <button
              type="button"
              class="bt"
              disabled={!!busyAct}
              onClick={() =>
                void runAction("stop", () =>
                  call<MessageResult>("backup_plans.stop_run", { run_id: active.id }),
                )
              }
            >
              {busyAct === "stop" ? "Stopping…" : "Stop"}
            </button>
          ) : (
            <button
              type="button"
              class="btn"
              disabled={!!busyAct || !keySaved}
              onClick={() =>
                void runAction("run", () =>
                  call<MessageResult>("backup_plans.run", { id: plan.id }),
                )
              }
            >
              {busyAct === "run" ? "Starting…" : "Back up now"}
            </button>
          )}
          <button
            type="button"
            class="bt"
            disabled={!copies || copies.length === 0 || !!active}
            onClick={() => copies && copies.length > 0 && void openRestoreModal(plan, copies)}
          >
            Restore…
          </button>
          <button
            type="button"
            class="bt bk-more-btn"
            aria-label="More actions"
            aria-haspopup="menu"
            aria-expanded={!!menu}
            onPointerDown={(e) => menu && e.stopPropagation()}
            onClick={openMenu}
          >
            <MoreHorizontal size={18} aria-hidden="true" />
          </button>
        </div>
      </header>

      {actErr && <p class="bk-err" role="alert">{actErr}</p>}
      {actNote && <p class="bk-note" role="status">{actNote}</p>}

      {active && (
        <div class="bk-progress" role="status">
          <div class="bk-progress-top">
            <span>{info.label}</span>
            {info.progress && <span class="bk-muted">{progressPct}%</span>}
          </div>
          {info.progress && (
            <span class="bk-bar">
              <svg viewBox="0 0 100 4" preserveAspectRatio="none" aria-hidden="true">
                <rect class="bk-bar-fill" x="0" y="0" width={progressPct} height="4" />
              </svg>
            </span>
          )}
        </div>
      )}

      <dl class="bk-facts">
        <div>
          <dt>Last result</dt>
          <dd class={info.tone === "bad" ? "bad" : info.tone === "ok" ? "ok" : info.tone === "warn" ? "warn" : ""}>
            {info.label}
          </dd>
        </div>
        <div>
          <dt>Next run</dt>
          <dd>{fmtNext(plan.next, plan.paused)}</dd>
        </div>
        <div>
          <dt>Size</dt>
          <dd>{plan.used > 0 ? fmtSize(plan.used) : "—"}</dd>
        </div>
        <div>
          <dt>Copies</dt>
          <dd>{plan.copies}</dd>
        </div>
        <div>
          <dt>Last test</dt>
          <dd class={plan.checked ? (plan.check_ok ? "ok" : "bad") : ""}>{lastTestText(plan)}</dd>
        </div>
        <div>
          <dt>Where it goes</dt>
          <dd>{place ? `${place.host_name}: ${place.path}` : "—"}</dd>
        </div>
        <div>
          <dt>Schedule</dt>
          <dd>{fmtSchedule(plan)}</dd>
        </div>
        <div>
          <dt>Keep</dt>
          <dd>{fmtKeep(plan)}</dd>
        </div>
      </dl>

      <section class="bk-sec" aria-label="Copies">
        <div class="bk-sec-h">
          <h3>Copies</h3>
          {plan.last_ok > 0 && <span class="bk-hint">Last good copy {ago(plan.last_ok)}</span>}
        </div>
        {copiesErr && <p class="bk-err" role="alert">{copiesErr}</p>}
        {copies === null && <p class="bk-muted" role="status">Reading copies…</p>}
        {copies !== null && copies.length === 0 && !copiesErr && (
          <p class="bk-muted">No copies yet. Use "Back up now" to make the first one.</p>
        )}
        {copies !== null && copies.length > 0 && (
          <ul class="bk-copies">
            {copies.map((c) => (
              <li key={c.id}>
                <span class="two">
                  <strong>{fmtTime(c.time)}</strong>
                  <small>
                    {fmtSize(c.bytes)} · {c.files.toLocaleString("en-US")} {c.files === 1 ? "file" : "files"}
                  </small>
                </span>
                {plan.kind === "opsdesk" ? (
                  <button
                    type="button"
                    class="bt"
                    disabled={!!dlCopy}
                    onClick={() => void dlOne(c.id)}
                  >
                    {dlCopy === c.id ? "Preparing…" : "Download"}
                  </button>
                ) : (
                  <button
                    type="button"
                    class="bt"
                    disabled={!!active}
                    onClick={() => void openRestoreModal(plan, copies, c.id)}
                  >
                    Restore
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>

      {menu && <PopMenu at={menu} onClose={() => setMenu(null)} />}
    </div>
  );
}
