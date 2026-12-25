// Docker, Stacks: the stacks on every server, then containers without one, then checks that belong to no
// stack. A stack's own page has its address check, updates, images and containers.
import "../services/apps.css";
import { useState } from "preact/hooks";
import { restartStack, useDocker } from "../../docker-data";
import { ago } from "../../format";
import { PageHead } from "../../page-head";
import { checksStaleNote, restartAskText, stackRowKey, whyNoRestart, type StackRow } from "../../stack-model";
import { useTick } from "../../store";
import type { Tone } from "../../types";
import { Skeleton } from "../../ui";
import { St } from "../dash/bits";
import { op } from "../network/common";
import { ServiceView } from "../services/detail";
import { targetOf } from "../services/form";
import { Confirm, Status, usePartAction } from "../settings/common";
import { stackRunNote } from "../updates/common";
import { dockerStatus } from "./status";
import { dockerTabs } from "./tabs";

const short = (d: string) => (d ? d.replace("sha256:", "").slice(0, 12) : "—");
const RESULT: Record<string, string> = { ok: "Updated", updated: "Updated", unchanged: "Already current", failed: "Failed", rolled_back: "Rolled back" };

const stackHref = (r: StackRow) => `/app/apps/stacks/${encodeURIComponent(r.hostId)}/${encodeURIComponent(r.name)}`;

function toneOf(t: Tone): "warn" | "bad" | undefined {
  return t === "bad" ? "bad" : t === "warn" ? "warn" : undefined;
}

function Line({ href, name, where, tone, word }: { href: string; name: string; where: string; tone: Tone; word: string }) {
  return (
    <li>
      <a class="two" href={href}>
        <strong>{name}</strong>
        <small>{where}</small>
      </a>
      <St tone={tone}>{word}</St>
    </li>
  );
}

export function StacksPage() {
  const d = useDocker();
  const [find, setFind] = useState("");
  useTick(15);
  const want = find.trim().toLowerCase();
  const has = (...words: string[]) => !want || words.join(" ").toLowerCase().includes(want);
  const stacks = d.stacks.filter((r) => has(r.name, r.hostName, ...r.checks.map((c) => `${c.name} ${targetOf(c)}`), ...(r.containers ?? []).map((c) => c.name)));
  const loose = d.loose.filter((l) => has(l.box.name, l.hostName, l.box.image));
  const other = d.other.filter((s) => has(s.name, targetOf(s), s.section));
  const none = !d.stacks.length && !d.loose.length && !d.other.length;
  const stale = checksStaleNote(d.services);
  const status = dockerStatus(d);
  return (
    <div class="docker-page">
      <PageHead
        title="Docker"
        status={status?.text}
        tone={status?.tone}
        tabs={dockerTabs("stacks")}
        actions={<a class="btn secondary" href="/app/apps/made">Make or change a stack</a>}
      />
      <div class="docker-body">
        {d.errors.map((e) => <p class="error" role="alert" key={e}>{e}</p>)}
        {stale && <p class="warn-line" role="status">{stale}</p>}
        <div class="apps-tools">
          <input class="search" type="search" placeholder="Find a stack" aria-label="Find a stack" value={find} onInput={(e) => setFind(e.currentTarget.value)} />
        </div>
        {d.loading && none && <Skeleton />}
        {!d.loading && none && <p class="muted">No stacks yet. The + button adds a stack or an address, or finds what runs on your servers.</p>}
        {want && !stacks.length && !loose.length && !other.length && <p class="s" role="status">Nothing matches “{find}”.</p>}
        {stacks.length > 0 && (
          <ul class="rows" aria-label="Stacks">
            {stacks.map((r) => <Line key={r.key} href={stackHref(r)} name={r.name} where={r.hostName} tone={r.note ? "bad" : r.state.tone} word={r.note || r.state.word} />)}
          </ul>
        )}
        {loose.length > 0 && (
          <section aria-labelledby="docker-loose">
            <h2 class="ph-section" id="docker-loose">Containers without a stack</h2>
            <ul class="rows">
              {loose.map((l) => <Line key={l.key} href={`/app/apps/containers/${encodeURIComponent(l.hostId)}/${encodeURIComponent(l.box.name)}`} name={l.box.name} where={l.hostName} tone={l.box.tone} word={l.box.word[0].toUpperCase() + l.box.word.slice(1)} />)}
            </ul>
          </section>
        )}
        {other.length > 0 && (
          <section aria-labelledby="docker-other">
            <h2 class="ph-section" id="docker-other">Other checks</h2>
            <ul class="rows">
              {other.map((s) => <Line key={s.id} href={`/app/apps/checks/${s.id}`} name={s.name} where={targetOf(s)} tone={s.state.tone} word={s.state.label} />)}
            </ul>
          </section>
        )}
      </div>
    </div>
  );
}

export function StackPage({ host, name }: { host: string; name: string }) {
  const d = useDocker();
  const act = usePartAction(() => void d.loadFleet(), false);
  const [restarting, setRestarting] = useState(false);
  const [restartErr, setRestartErr] = useState("");
  const [restartNote, setRestartNote] = useState("");
  useTick(15);
  const row = d.stacks.find((r) => r.key === stackRowKey(host, name));
  if (!row) {
    const loading = d.loading || !d.answered;
    return (
      <div class="docker-page">
        <PageHead title={name} back={{ label: "Stacks", href: "/app/apps" }} tabs={dockerTabs("stacks")} />
        <div class="docker-body">
          {loading ? <Skeleton /> : <><p class="error" role="alert">No such stack.</p><p><a href="/app/apps">All stacks</a></p></>}
        </div>
      </div>
    );
  }
  const s = row.stack;
  const lr = s?.last_run;
  const checked = Math.max(0, ...(s?.images ?? []).map((i) => i.checked || 0));
  const noRestart = whyNoRestart(row);
  const canRestart = !!row.containers?.length && !noRestart;
  const status = { text: row.note || row.state.word, tone: row.note ? "bad" as const : toneOf(row.state.tone) };
  async function doRestart() {
    if (!row) return;
    setRestarting(true);
    setRestartErr("");
    setRestartNote("");
    try {
      const res = await restartStack(row, (box) => d.updateContainer(host, box));
      if (res.ok) setRestartNote(res.text);
      else setRestartErr(res.text);
      void d.askServer(host);
    } finally {
      setRestarting(false);
    }
  }
  return (
    <div class="docker-page">
      <PageHead
        title={row.name}
        status={status.text}
        tone={status.tone}
        back={{ label: "Stacks", href: "/app/apps" }}
        tabs={dockerTabs("stacks")}
        actions={(canRestart || (s && s.updates !== "self")) ? (
          <>
            {canRestart && (
              <Confirm
                label={restarting ? "Restarting…" : "Restart"}
                title={`Restart ${row.name}?`}
                confirmLabel="Restart"
                busy={restarting}
                onConfirm={async () => void (await doRestart())}
              >
                {restartAskText(row)}
              </Confirm>
            )}
            {s && s.updates !== "self" && !s.locked && (
              <button type="button" class="bt" disabled={act.busy} onClick={() => void act.run(() => op("patching.stack_auto", { host_id: s.host_id, path: s.path, auto: s.updates !== "auto" }), () => (s.updates === "auto" ? `${s.name}: automatic updates off.` : `${s.name}: automatic updates on.`))}>
                {s.updates === "auto" ? "Turn auto off" : "Turn auto on"}
              </button>
            )}
            {s && s.updates !== "self" && !s.locked && (
              <Confirm label="Update now" title={`Update ${s.name} on ${s.host_name}?`} confirmLabel="Update now" busy={act.busy} secondary onConfirm={async () => void (await act.run(() => op("patching.stacks_run", { host_id: s.host_id, targets: [s.path] }), (r) => stackRunNote(r, s.name)))}>
                Pulls the newest images and restarts the stack. If it is not healthy afterwards, the old images are put back.
              </Confirm>
            )}
          </>
        ) : undefined}
      />
      <div class="docker-body">
        {d.errors.map((e) => <p class="error" role="alert" key={e}>{e}</p>)}
        <p class="s">
          {row.hostName}
          {s && <> · <span class="num">{s.path}</span> · {s.updates === "auto" ? "updates automatically" : s.updates === "self" ? "updates itself" : "updates by hand"}</>}
          {checked > 0 && <> · checked {ago(checked)}</>}
          {lr && (lr.finished_at ? <> · last run <span class={row.note ? "bad-text" : ""}>{RESULT[lr.result ?? ""] ?? lr.result ?? "ran"}</span> {ago(lr.finished_at)}</> : " · never updated by OpsDesk")}
          {s?.reason ? ` · ${s.reason}` : ""}
        </p>
        {noRestart && <p class="s">{noRestart}</p>}
        <Status error={restartErr || act.error} note={restartNote || act.note} />
        {row.checks.map((c) => <ServiceView key={c.id} id={c.id} part />)}
        <section aria-labelledby="stack-boxes">
          <h2 class="ph-section" id="stack-boxes">Containers</h2>
          {!row.containers && <Skeleton />}
          {row.containers && !row.containers.length && <p class="s">No containers reported for this stack.</p>}
          <ul class="rows">
            {(row.containers ?? []).map((c) => <Line key={c.name} href={`/app/apps/containers/${encodeURIComponent(host)}/${encodeURIComponent(c.name)}`} name={c.name} where={c.status} tone={c.tone} word={c.word[0].toUpperCase() + c.word.slice(1)} />)}
          </ul>
        </section>
        {s && s.images.length > 0 && (
          <section aria-labelledby="stack-images">
            <h2 class="ph-section" id="stack-images">Images</h2>
            <table>
              <thead><tr><th>Image</th><th>Running</th><th>Latest</th></tr></thead>
              <tbody>
                {s.images.map((i) => (
                  <tr key={i.name}>
                    <td class="num">{i.name}</td>
                    <td class="num">{short(i.local)}</td>
                    <td class="num">{i.newer ? short(i.registry) : "same"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        )}
      </div>
    </div>
  );
}
