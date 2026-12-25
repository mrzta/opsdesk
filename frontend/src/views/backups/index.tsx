// Backups (/app/backups): encrypted copies of Docker stacks, folders and OpsDesk itself.
import { Plus } from "lucide-preact";
import { useState } from "preact/hooks";
import { PageHead } from "../../page-head";
import { usePlus } from "../../plus";
import { usePoll } from "../../poll";
import { decode, navigate } from "../../router";
import { Skeleton } from "../../ui";
import {
  fmtNext,
  pageStatus,
  pct,
  planStateInfo,
  planWhat,
  useBackupView,
} from "./data";
import { HistoryTab } from "./history-tab";
import { openAddPlace } from "./place-modal";
import { PlacesTab } from "./places-tab";
import { PlanDetail } from "./plan-detail";
import { openPlanForm } from "./plan-modal";
import { openRecoveryKey } from "./recovery-key";
import { SetupFlow } from "./setup";
import "./backups.css";

type Tab = "backups" | "places" | "history";

function routeOf(path: string): { tab: Tab; planId: string } {
  const rest = path === "/backups" ? "" : path.slice("/backups/".length);
  if (rest === "places") return { tab: "places", planId: "" };
  if (rest === "history") return { tab: "history", planId: "" };
  return { tab: "backups", planId: rest ? decode(rest.split("/")[0]) : "" };
}

export function BackupsView({ path }: { path: string }) {
  const { data, error, loaded, reload } = useBackupView();
  const [setupKeyOpen, setSetupKeyOpen] = useState(false);
  const { tab, planId } = routeOf(path);

  const hasRunning = !!data && (data.running.length > 0 || data.plans.some((p) => p.state === "running"));
  // Poll every 3 s only while something runs (usePoll automatically pauses when hidden).
  usePoll(reload, hasRunning, 3000, false);

  const openAdd = (prefill?: { host_id: string; stack: string }) => {
    if (!data) return;
    void openPlanForm({
      places: data.places,
      prefill,
      onSaved: (id) => navigate(`/backups/${encodeURIComponent(id)}`),
    });
  };

  usePlus(() => {
    if (!data) return [];
    if (tab === "places") return [{ label: "Add place", run: () => void openAddPlace() }];
    return [{ label: "Add backup", run: () => openAdd() }];
  });

  const status = pageStatus(data);
  const tabs = [
    { label: "Backups", href: "/app/backups", on: tab === "backups" },
    { label: "Where they go", href: "/app/backups/places", on: tab === "places" },
    { label: "History", href: "/app/backups/history", on: tab === "history" },
  ];
  const isFirstVisit = !!data && data.plans.length === 0 && data.places.length === 0;

  if (!loaded) {
    return (
      <div class="board bk-page">
        <PageHead title="Backups" status="Loading backups…" tabs={tabs} />
        <Skeleton rows={4} label="Loading backups" />
      </div>
    );
  }

  if (!data) {
    return (
      <div class="board bk-page">
        <PageHead title="Backups" status="Backups are not available" tone="bad" tabs={tabs} />
        <p class="error" role="alert">{error}</p>
        <div class="btn-row">
          <button type="button" class="btn secondary" onClick={() => void reload()}>Try again</button>
        </div>
      </div>
    );
  }

  const chosen = tab === "backups"
    ? (planId ? data.plans.find((p) => p.id === planId) : data.plans[0]) ?? null
    : null;

  const historyKey = `${data.running.map((r) => `${r.id}:${r.result}`).join(",")}|${data.plans.map((p) => `${p.id}:${p.last_ok}:${p.state}`).join(",")}`;

  return (
    <div class="board bk-page">
      <PageHead
        title="Backups"
        status={status.text}
        tone={status.tone}
        tabs={isFirstVisit && tab === "backups" ? undefined : tabs}
        actions={
          !isFirstVisit && (
            <button type="button" class="btn" onClick={() => openAdd()}>
              <Plus size={16} aria-hidden="true" />
              <span>Add backup</span>
            </button>
          )
        }
      />

      {error && <p class="error" role="alert">{error}</p>}

      {!data.key.saved && data.plans.length > 0 && !setupKeyOpen && (
        <div class="bk-banner" role="status">
          <p>
            <strong>Nothing runs yet.</strong> Save your recovery key outside OpsDesk to turn backups on.
          </p>
          <button
            type="button"
            class="btn"
            onClick={() =>
              void openRecoveryKey(false).catch(() => {
                setSetupKeyOpen(true);
              })
            }
          >
            Save recovery key
          </button>
        </div>
      )}

      {setupKeyOpen && !data.key.saved ? (
        <SetupFlow
          data={data}
          initialStep={3}
          onDone={(id) => {
            setSetupKeyOpen(false);
            if (id) navigate(`/backups/${encodeURIComponent(id)}`);
          }}
        />
      ) : tab === "places" ? (
        <PlacesTab places={data.places} keyInfo={data.key} />
      ) : tab === "history" ? (
        <HistoryTab refreshKey={historyKey} />
      ) : isFirstVisit ? (
        <SetupFlow
          data={data}
          onDone={(id) => {
            if (id) navigate(`/backups/${encodeURIComponent(id)}`);
          }}
        />
      ) : (
        <div class={`bk-split${planId ? " chosen" : ""}`}>
          <div class="bk-side">
            {data.plans.length === 0 ? (
              <div class="bk-empty">
                <p>No backups yet. Pick what to copy into your place.</p>
                <button type="button" class="btn" onClick={() => openAdd()}>
                  <Plus size={15} aria-hidden="true" />
                  <span>Add backup</span>
                </button>
              </div>
            ) : (
              <ul class="bk-list" aria-label="Backup plans">
                {data.plans.map((p) => {
                  const st = planStateInfo(p, data.running);
                  const prog = st.progress ? pct(st.progress.done, st.progress.total) : 0;
                  const isCurrent = chosen?.id === p.id;
                  return (
                    <li key={p.id}>
                      <a
                        class="bk-item"
                        href={`/app/backups/${encodeURIComponent(p.id)}`}
                        aria-current={isCurrent ? "true" : undefined}
                      >
                        <div class="bk-item-top">
                          <strong>{p.name}</strong>
                          <span class="bk-item-next">{fmtNext(p.next, p.paused)}</span>
                        </div>
                        <span class="bk-item-sub">{planWhat(p)}</span>
                        <span class={`bk-item-state tone-${st.tone}`}>
                          <span class={`bk-dot ${st.tone}`} aria-hidden="true" />
                          <span>{st.label}</span>
                        </span>
                        {st.progress && (
                          <span class="bk-bar">
                            <svg viewBox="0 0 100 4" preserveAspectRatio="none" aria-hidden="true">
                              <rect class="bk-bar-fill" x="0" y="0" width={prog} height="4" />
                            </svg>
                          </span>
                        )}
                      </a>
                    </li>
                  );
                })}
              </ul>
            )}

            {data.unprotected.length > 0 && (
              <section class="bk-unprot" aria-label="Not backed up yet">
                <h3>Not backed up yet</h3>
                <ul class="bk-unprot-list">
                  {data.unprotected.map((u) => (
                    <li key={`${u.host_id}:${u.stack}`}>
                      <span class="two">
                        <strong>{u.stack}</strong>
                        <small>{u.host_name}</small>
                      </span>
                      <button
                        type="button"
                        class="bt"
                        aria-label={`Back up ${u.stack} on ${u.host_name}`}
                        onClick={() => openAdd({ host_id: u.host_id, stack: u.stack })}
                      >
                        <Plus size={15} aria-hidden="true" />
                      </button>
                    </li>
                  ))}
                </ul>
              </section>
            )}
          </div>

          {chosen ? (
            <PlanDetail
              key={chosen.id}
              plan={chosen}
              places={data.places}
              running={data.running}
              keySaved={data.key.saved}
            />
          ) : planId ? (
            <div class="bk-detail">
              <p class="bk-muted">That backup could not be found.</p>
              <a class="btn secondary" href="/app/backups">All backups</a>
            </div>
          ) : (
            <div class="bk-detail" />
          )}
        </div>
      )}
    </div>
  );
}
