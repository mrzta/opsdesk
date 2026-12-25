// A stack's own page: its state, the check of its address, update state, images and containers.
import { useState } from "preact/hooks";
import { restartStack } from "../../../src/docker-data";
import { ago } from "../../../src/format";
import { restartAskText, whyNoRestart, type StackRow } from "../../../src/stack-model";
import { loadServices } from "../../../src/store";
import type { Service } from "../../../src/types";
import { toneClass } from "../../pieces";
import { CheckDetail } from "./check-detail";
import { confirmAsk, containerAct, errText, StatusLine, stackAuto, updateStack, useAct } from "./common";
import { StackIcon } from "./icon";
import type { Act, Box } from "./types";
import { cap, containerAddress, RESULT_NAMES, shortDigest, up } from "./types";

const DONE: Record<Act, string> = { start: "started", stop: "stopped", restart: "restarted" };

export function StackDetail({
  row,
  containerError,
  hostAddress,
  onRefresh,
  onRetryContainers,
  onSelectContainer,
  onContainerChanged,
  onEditCheck,
  onRemovedCheck,
}: {
  row: StackRow;
  containerError: string;
  hostAddress: string;
  onRefresh: () => void;
  onRetryContainers: () => void;
  onSelectContainer: (c: Box) => void;
  onContainerChanged: (c: Box) => void;
  onEditCheck: (s: Service) => void;
  onRemovedCheck: (s: Service) => void;
}) {
  const stack = row.stack;
  const containers = row.containers;
  const act = useAct(onRefresh);
  const [cBusy, setCBusy] = useState(false);
  const [cErr, setCErr] = useState("");
  const [cNote, setCNote] = useState("");
  const [rBusy, setRBusy] = useState(false);
  const [rErr, setRErr] = useState("");
  const [rNote, setRNote] = useState("");
  const mine = containers ?? [];
  const noRestart = whyNoRestart(row);
  const canRestart = mine.length > 0 && !noRestart;
  const checked = Math.max(0, ...(stack?.images ?? []).map((i) => i.checked || 0));
  const lr: { finished_at?: number; result?: string } = stack?.last_run ?? {};
  const lrBad = lr.result === "failed" || lr.result === "rolled_back";
  const openUrl = mine.map((c) => containerAddress(hostAddress, c)).find(Boolean) ?? "";

  async function restartAll() {
    const ok = await confirmAsk(`Restart ${row.name}?`, restartAskText(row), "Restart");
    if (!ok) return;
    act.clear();
    setRErr("");
    setRNote("");
    setRBusy(true);
    try {
      const res = await restartStack(row, onContainerChanged);
      if (res.ok) setRNote(res.text);
      else setRErr(res.text);
      onRefresh();
    } finally {
      setRBusy(false);
    }
  }

  async function runStackAct<T>(fn: () => Promise<T>, done?: (r: T) => string) {
    setRErr("");
    setRNote("");
    return act.run(fn, done);
  }

  async function updateNow() {
    if (!stack) return;
    const ok = await confirmAsk(
      `Update ${stack.name} on ${stack.host_name}?`,
      "Pulls the newest images and restarts the stack. If it is not healthy afterwards, the old images are put back.",
      "Update now",
    );
    if (ok) await runStackAct(() => updateStack(stack), (x) => x);
  }

  async function runBox(c: Box, a: Act) {
    if (a !== "start") {
      const ok = await confirmAsk(
        `${a === "restart" ? "Restart" : "Stop"} ${c.name}?`,
        a === "restart" ? "It is away for a few seconds." : "It stays stopped until you start it again.",
        a === "restart" ? "Restart" : "Stop",
      );
      if (!ok) return;
    }
    setCErr("");
    setCNote("");
    setCBusy(true);
    try {
      const updated = await containerAct(row.hostId, c.name, a);
      onContainerChanged(updated);
      if (a !== "stop" && !up(updated)) setCErr(`${c.name} was started but stopped again. Its log says why.`);
      else setCNote(`${c.name} ${DONE[a]}.`);
    } catch (e) {
      setCErr(errText(e));
    } finally {
      setCBusy(false);
    }
  }

  return (
    <div class="ap-detailbody">
      <div class="ap-dhead">
        <span class="ap-dicon"><StackIcon size={26} /></span>
        <div class="ap-title">
          <h2 class="ph-section">{row.name}</h2>
          <small>{row.hostName}{stack && <> · <span class="ap-mono">{stack.path}</span></>}</small>
        </div>
        <span class={`ap-pill ${toneClass(row.state.tone)}`}>{row.state.word}</span>
      </div>

      {row.note && <p class="ap-line ap-bad">{row.note}.</p>}
      {stack && (
        <p class="ap-line">
          {stack.updates === "auto" ? "Updates automatically" : stack.updates === "self" ? "Updates itself" : "Updates by hand"}
          {checked > 0 ? ` · checked ${ago(checked)}` : ""}
          {lr.finished_at ? (
            <>
              {" · last run "}
              <span class={lrBad ? "ap-bad" : ""}>{RESULT_NAMES[lr.result ?? ""] ?? lr.result ?? "ran"}</span> {ago(lr.finished_at)}
            </>
          ) : (
            " · never updated by OpsDesk"
          )}
        </p>
      )}
      {stack?.reason && <p class="ap-line">{stack.reason}</p>}
      {openUrl && !row.checks.length && (
        <p class="ap-addressrow">
          <span class="ap-label">Address</span>
          <a class="ap-address" href={openUrl} target="_blank" rel="noopener noreferrer">{openUrl}</a>
        </p>
      )}

      {(canRestart || stack) && (
        <div class="ap-actions">
          {canRestart && (
            <button type="button" class="ap-btn primary" disabled={rBusy || act.busy || cBusy} onClick={() => void restartAll()}>
              {rBusy ? "Restarting…" : "Restart"}
            </button>
          )}
          {stack && stack.updates !== "self" && !stack.locked && (
            <button type="button" class={canRestart ? "ap-btn" : "ap-btn primary"} disabled={act.busy || rBusy} onClick={() => void runStackAct(() => stackAuto(stack), (x) => x)}>
              {stack.updates === "auto" ? "Turn auto off" : "Turn auto on"}
            </button>
          )}
          {stack && stack.updates !== "self" && (
            <button type="button" class="ap-btn" disabled={act.busy || rBusy} onClick={() => void updateNow()}>Update now</button>
          )}
          {stack?.locked && !noRestart && <span class="ap-muted">Not updated from here: {stack.locked}.</span>}
        </div>
      )}
      {noRestart && <p class="ap-muted">{noRestart}</p>}
      <StatusLine error={rErr || act.error} note={rNote || act.note} />

      {row.checks.map((s) => (
        <section class="ap-section" key={s.id} aria-label={`Check of ${s.name}`}>
          <CheckDetail s={s} onChanged={() => void loadServices()} onEdit={onEditCheck} onRemoved={onRemovedCheck} />
        </section>
      ))}

      {stack && (
        <section class="ap-section" aria-label="Images">
          <h2 class="ph-section">Images <small>{stack.images.length ? `${stack.images.filter((i) => i.newer).length} newer` : ""}</small></h2>
          {!stack.images.length ? (
            <p class="ap-muted">No images reported.</p>
          ) : (
            <table class="ap-table">
              <thead><tr><th>Image</th><th>Running</th><th>Latest</th></tr></thead>
              <tbody>
                {stack.images.map((i) => (
                  <tr key={i.name}>
                    <td class="ap-mono">{i.name}</td>
                    <td data-label="Running" class="ap-mono">{shortDigest(i.local)}</td>
                    <td data-label="Latest" class="ap-mono">{i.newer ? shortDigest(i.registry) : "same"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      )}

      <section class="ap-section" aria-label="Containers in this stack">
        <h2 class="ph-section">Containers <small>{containers ? mine.length : ""}</small></h2>
        {containerError && (
          <p class="ap-err" role="alert">
            {containerError}{" "}
            <button type="button" class="ap-linkbtn" onClick={onRetryContainers}>Try again</button>
          </p>
        )}
        {!containers && !containerError && <p class="ap-muted" role="status">Loading containers…</p>}
        {containers && !mine.length && <p class="ap-muted">No containers reported for this stack.</p>}
        <StatusLine error={cErr} note={cNote} />
        {mine.length > 0 && (
          <ul class="ap-rows">
            {mine.map((c) => (
              <li key={c.name} class="ap-crow">
                <button type="button" class="ap-rowlink" onClick={() => onSelectContainer(c)} title={`Open ${c.name}`}>
                  <strong>{c.name}</strong>
                  <small>{c.status}</small>
                </button>
                <span class={`ap-pill ${toneClass(c.tone)}`}>{cap(c.word)}</span>
                <span class="ap-rowacts">
                  {!c.own && (
                    <>
                      {!up(c) ? (
                        <button type="button" class="ap-btn ap-mini primary" disabled={cBusy} onClick={() => void runBox(c, "start")}>Start</button>
                      ) : (
                        <>
                          <button type="button" class="ap-btn ap-mini" disabled={cBusy} onClick={() => void runBox(c, "restart")}>Restart</button>
                          <button type="button" class="ap-btn ap-mini" disabled={cBusy} onClick={() => void runBox(c, "stop")}>Stop</button>
                        </>
                      )}
                    </>
                  )}
                  <button type="button" class="ap-btn ap-mini" onClick={() => onSelectContainer(c)}>Log</button>
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
