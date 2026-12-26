// The wizard to add or change a backup: what, which folders, where and when, and a last look.
// Also used as step 2 of first-time setup.
import { Plus } from "lucide-preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { call, read } from "../../api";
import { ask } from "../../modal";
import { useDevices } from "../../store";
import { backupErr, fmtKeep, fmtSchedule, fmtSize, linuxServers, loadBackups, unprotectedStacks } from "./data";
import { chosenSize, FoldersStep, leftOut } from "./plan-folders";
import { openAddPlace } from "./place-modal";
import type { LookResult, Place, Plan, PlanEvery, PlanFormInput, PlanKind, PlanSaveResult, SuggestResult } from "./types";
import { WEEKDAYS } from "./types";

const KINDS: { id: PlanKind; title: string; hint: string }[] = [
  { id: "stack", title: "Docker stack", hint: "One app: its settings and all of its data." },
  { id: "folders", title: "Folders", hint: "OpsDesk looks at a server and suggests what to copy." },
  { id: "opsdesk", title: "OpsDesk itself", hint: "Settings, devices, keys and backup plans." },
];

type Step = "what" | "folders" | "stack" | "where" | "check";
const STEP_TITLE: Record<Step, string> = {
  what: "What to back up",
  folders: "Which folders",
  stack: "Which stack",
  where: "Where and when",
  check: "Check and save",
};
const stepsFor = (kind: PlanKind): Step[] => (kind === "opsdesk" ? ["what", "where", "check"] : ["what", kind === "stack" ? "stack" : "folders", "where", "check"]);
const isRoot = (path: string) => /^\/+$/.test(path);

export type PlanPrefill = {
  host_id?: string;
  stack?: string;
  kind?: PlanKind;
  place_id?: string;
};

function parseLines(text: string): string[] {
  return text.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
}

function defaultName(kind: PlanKind, stack: string, hostName: string, paths: string[]): string {
  if (kind === "opsdesk") return "OpsDesk";
  if (kind === "stack") return stack ? `${stack}` : "";
  if (paths.length === 1) {
    const seg = paths[0].replace(/\/+$/, "").split("/").pop();
    return seg ? (hostName ? `${hostName} ${seg}` : seg) : hostName;
  }
  return hostName ? `${hostName} folders` : "";
}

export function PlanForm({
  places,
  editing,
  prefill,
  onSaved,
  onCancel,
  submitLabel,
  onPlacesChanged,
}: {
  places: Place[];
  editing?: Plan;
  prefill?: PlanPrefill;
  onSaved: (id: string) => void;
  onCancel?: () => void;
  submitLabel?: string;
  onPlacesChanged?: (places: Place[]) => void;
}) {
  const { devices } = useDevices();
  const servers = linuxServers(devices);
  const startHost = editing?.host_id || prefill?.host_id || servers.find((d) => d.host_id === unprotectedStacks()[0]?.host_id)?.host_id || servers[0]?.host_id || "";

  const [kind, setKind] = useState<PlanKind>(editing?.kind || prefill?.kind || (prefill?.stack ? "stack" : "stack"));
  const [name, setName] = useState(editing?.name || prefill?.stack || "");
  const [nameTouched, setNameTouched] = useState(!!editing);
  const [hostId, setHostId] = useState(startHost);
  const [stack, setStack] = useState(editing?.stack || prefill?.stack || "");
  const [paths, setPaths] = useState<string[]>((editing?.paths ?? []).filter((p) => !isRoot(p)));
  const hadRoot = !!editing?.paths.some(isRoot);
  // A saved backup opens at its overview, unless it cannot work as it is.
  const [step, setStep] = useState<Step>(editing ? (hadRoot ? "folders" : "check") : prefill?.stack ? "stack" : "what");
  const [seenAll, setSeenAll] = useState(!!editing && !hadRoot);
  const [found, setFound] = useState<SuggestResult | null>(null);
  const [finding, setFinding] = useState(false);
  const [findErr, setFindErr] = useState("");
  const [again, setAgain] = useState(0);
  const [skipRemade, setSkipRemade] = useState(!editing || hadRoot);
  const heading = useRef<HTMLHeadingElement>(null);
  const [stop, setStop] = useState(editing ? editing.stop : true);
  const [placeId, setPlaceId] = useState(editing?.place_id || prefill?.place_id || places[0]?.id || "");
  const [every, setEvery] = useState<PlanEvery>(editing?.every || "day");
  const [weekday, setWeekday] = useState(editing?.weekday ?? 0);
  const [at, setAt] = useState(editing?.at || "03:00");
  const [daily, setDaily] = useState(editing?.daily ?? 7);
  const [weekly, setWeekly] = useState(editing?.weekly ?? 4);
  const [monthly, setMonthly] = useState(editing?.monthly ?? 6);
  const [excludedStackPaths, setExcludedStackPaths] = useState<string[]>(editing?.kind === "stack" ? editing.exclude : []);
  const [extraExcludeText, setExtraExcludeText] = useState(editing && editing.kind !== "stack" ? editing.exclude.join("\n") : "");
  const [extraReady, setExtraReady] = useState(!editing || editing.kind !== "stack");

  const [look, setLook] = useState<LookResult | null>(null);
  const [looking, setLooking] = useState(false);
  const [lookErr, setLookErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [localPlaces, setLocalPlaces] = useState<Place[]>(places);

  useEffect(() => {
    setLocalPlaces(places);
  }, [places]);

  useEffect(() => {
    if (!placeId && localPlaces[0]?.id) setPlaceId(localPlaces[0].id);
  }, [localPlaces.length]);

  useEffect(() => {
    if (!hostId && servers[0]?.host_id) setHostId(servers[0].host_id);
  }, [servers.length]);

  useEffect(() => {
    if (kind !== "stack" || !hostId) {
      setLook(null);
      return;
    }
    let alive = true;
    setLooking(true);
    setLookErr("");
    setLook(null);
    read<LookResult>("backup_plans.look", { host_id: hostId }).then(
      (r) => {
        if (!alive) return;
        setLook(r);
        setLooking(false);
        const picked = r.stacks.find((s) => s.name === stack) ?? (prefill?.stack ? undefined : r.stacks.find((s) => unprotectedStacks().some((u) => u.host_id === hostId && u.stack === s.name)) ?? r.stacks[0]);
        if (picked && !stack) setStack(picked.name);
        if (picked?.own) setStop(false);
        if (editing && editing.kind === "stack" && !extraReady) {
          const known = new Set((picked?.paths ?? []).map((p) => p.path));
          setExcludedStackPaths(editing.exclude.filter((ex) => known.has(ex)));
          setExtraExcludeText(editing.exclude.filter((ex) => !known.has(ex)).join("\n"));
          setExtraReady(true);
        }
      },
      (e) => {
        if (!alive) return;
        setLookErr(backupErr(e));
        setLooking(false);
      },
    );
    return () => {
      alive = false;
    };
  }, [kind, hostId]);

  const selectedServer = servers.find((d) => d.host_id === hostId);
  const selectedStack = look?.stacks.find((s) => s.name === stack) ?? null;

  useEffect(() => {
    if (selectedStack?.own && stop) setStop(false);
  }, [selectedStack?.own]);

  useEffect(() => {
    if (nameTouched) return;
    const auto = defaultName(kind, stack, selectedServer?.name || "", paths);
    if (auto) setName(auto);
  }, [kind, stack, selectedServer?.name, paths.join("|"), nameTouched]);

  function toggleStackPath(path: string, ticked: boolean) {
    setExcludedStackPaths((prev) => {
      const next = prev.filter((x) => x !== path);
      return ticked ? next : [...next, path];
    });
  }

  // Look at the server once its folders are asked for; what fits is ticked unless there was a choice already.
  const findHere = kind === "folders" && step === "folders" && !!hostId;
  const foundFor = useRef("");
  useEffect(() => {
    if (!findHere || foundFor.current === hostId) return;
    let alive = true;
    setFound(null);
    setFinding(true);
    setFindErr("");
    read<SuggestResult>("backup_plans.suggest", { host_id: hostId, plan_id: editing?.id ?? "" }).then(
      (r) => {
        if (!alive) return;
        foundFor.current = hostId;
        setFound(r);
        setFinding(false);
        if (!editing || hadRoot) setPaths((prev) => (prev.length ? prev : r.items.filter((i) => i.pick).map((i) => i.path)));
        else setSkipRemade(r.remade.length > 0 && r.remade.every((x) => editing.exclude.includes(x)));
        if (editing) {
          // What the wizard left out before is worked out again from the ticks.
          const ours = new Set([...r.remade, ...r.items.flatMap((i) => i.leave)]);
          setExtraExcludeText(editing.exclude.filter((x) => !ours.has(x)).join("\n"));
        }
      },
      (e) => {
        if (!alive) return;
        setFindErr(backupErr(e));
        setFinding(false);
      },
    );
    return () => {
      alive = false;
    };
  }, [findHere, hostId, again]);

  const steps = stepsFor(kind);
  const size = chosenSize(found, paths);
  const place = localPlaces.find((p) => p.id === placeId);
  /** The place is on a disk the chosen folders are on, too: both would be gone at once. */
  const sameDisk = (id: string) =>
    kind === "folders" && !!found?.items.some((i) => paths.includes(i.path) && i.disk.some((d) => found.place_disks[id]?.includes(d)));

  function go(to: Step) {
    setErr("");
    setStep(to);
    if (to === "check") setSeenAll(true);
    requestAnimationFrame(() => heading.current?.focus());
  }

  /** What is missing in a step, or "". */
  function missing(at: Step): string {
    if (at === "what" && kind !== "opsdesk" && !hostId) return "Choose a server.";
    if (at === "stack" && !stack) return "Choose a Docker stack.";
    if (at === "folders" && !paths.length) return "Choose at least one folder.";
    if (at === "where" && !placeId) return "Choose where the copies should go.";
    if (at === "where" && sameDisk(placeId)) return "The copies would be on the same disk as the folders. If it dies, both are gone. Choose another place.";
    return "";
  }

  function next() {
    const why = missing(step);
    if (why) return setErr(why);
    // Going back to one step from the overview leads straight to the overview again, when nothing else is missing.
    const open = steps.find((s) => missing(s));
    go(seenAll ? open ?? "check" : steps[steps.indexOf(step) + 1]);
  }

  async function addAnotherPlace() {
    const id = await openAddPlace();
    if (!id) return;
    const fresh = await loadBackups();
    if (fresh) {
      setLocalPlaces(fresh.places);
      onPlacesChanged?.(fresh.places);
    }
    setPlaceId(id);
  }

  async function submit(e: Event) {
    e.preventDefault();
    if (step !== "check") return next();
    setErr("");
    const cleanedName = name.trim();
    if (!cleanedName) {
      setErr("Give this backup a name.");
      return;
    }
    const open = steps.find((s) => missing(s));
    if (open) {
      go(open);
      setErr(missing(open));
      return;
    }
    const extraExcludes = parseLines(extraExcludeText);
    const exclude = kind === "stack"
      ? [...new Set([...excludedStackPaths, ...extraExcludes])]
      : kind === "folders" ? leftOut(found, paths, extraExcludes, skipRemade) : [];
    const input: PlanFormInput = {
      id: editing?.id ?? "",
      name: cleanedName,
      kind,
      host_id: kind === "opsdesk" ? "" : hostId,
      stack: kind === "stack" ? stack : "",
      paths: kind === "folders" ? paths : [],
      exclude,
      stop: kind === "stack" && !selectedStack?.own ? stop : false,
      place_id: placeId,
      every,
      weekday: every === "week" ? weekday : 0,
      at,
      daily: Math.max(0, Number(daily) || 0),
      weekly: Math.max(0, Number(weekly) || 0),
      monthly: Math.max(0, Number(monthly) || 0),
    };
    setBusy(true);
    try {
      const r = await call<PlanSaveResult>("backup_plans.save", { ...input });
      await loadBackups();
      onSaved(r.id);
    } catch (e2) {
      setErr(backupErr(e2));
    } finally {
      setBusy(false);
    }
  }

  const stackPaths = selectedStack?.paths ?? [];
  const leaves = kind === "folders" ? leftOut(found, paths, parseLines(extraExcludeText), skipRemade) : excludedStackPaths;
  const num = steps.indexOf(step) + 1;

  return (
    <form class="bk-form" onSubmit={submit}>
      <div class="bk-wiz-head">
        <h3 ref={heading} tabIndex={-1}>{STEP_TITLE[step]}</h3>
        <span>Step {num} of {steps.length}</span>
        <svg class="bk-wiz-bar" viewBox="0 0 100 3" preserveAspectRatio="none" aria-hidden="true">
          <rect width={(100 * num) / steps.length} height="3" />
        </svg>
      </div>

      {step === "what" && (
        <>
        <div class="field">
          <div class="bk-choices" role="group" aria-label="What to back up">
            {KINDS.map((k) => (
              <button
                key={k.id}
                type="button"
                class="bk-choice"
                aria-pressed={kind === k.id}
                disabled={busy || !!editing}
                onClick={() => {
                  setKind(k.id);
                  setSeenAll(false);
                }}
              >
                <strong>{k.title}</strong>
                <small>{k.hint}</small>
              </button>
            ))}
          </div>
        </div>

          {kind === "opsdesk" ? (
            <p>OpsDesk copies its own settings, devices, keys and backup plans as one encrypted file.</p>
          ) : (
        <label class="field">
          <span>Machine</span>
          <select
            value={hostId}
            disabled={busy || !!editing}
            onChange={(e) => {
              setHostId(e.currentTarget.value);
              setStack("");
              setExcludedStackPaths([]);
              setPaths([]);
              setFound(null);
              foundFor.current = "";
              setNameTouched(false);
            }}
          >
            {servers.length === 0 && <option value="">No Linux servers available</option>}
            {servers.map((d) => (
              <option key={d.host_id} value={d.host_id}>
                {d.name}{d.this_server ? " (this server)" : ""}
              </option>
            ))}
          </select>
        </label>
          )}
        </>
      )}

      {step === "stack" && (
        <>
          {looking && <p class="bk-muted" role="status">Looking for Docker stacks…</p>}
          {lookErr && <p class="bk-err" role="alert">{lookErr}</p>}
          {look && (
            <label class="field">
              <span>Stack</span>
              <select
                value={stack}
                disabled={busy || !!editing}
                onChange={(e) => {
                  setStack(e.currentTarget.value);
                  setExcludedStackPaths([]);
                }}
              >
                {look.stacks.length === 0 && <option value="">None on this machine. Go back and choose Folders, or another machine.</option>}
                {look.stacks.map((s) => (
                  <option key={s.name} value={s.name}>
                    {s.name}{s.own ? " (OpsDesk itself)" : ""} · {s.running}/{s.total} running
                  </option>
                ))}
              </select>
            </label>
          )}

          {stackPaths.length > 0 && (
            <div class="field">
              <span>Included folders (untick any to skip)</span>
              <div class="bk-checks" role="group" aria-label="Stack folders">
                {stackPaths.map((sp) => {
                  const ticked = !excludedStackPaths.includes(sp.path);
                  return (
                    <label key={sp.path} class="bk-check-row">
                      <input
                        type="checkbox"
                        checked={ticked}
                        disabled={busy}
                        onChange={(e) => toggleStackPath(sp.path, e.currentTarget.checked)}
                      />
                      <span>
                        <strong>{sp.path}</strong>
                        <small>{sp.kind === "compose" ? "Its settings" : sp.kind === "volume" ? `Data (${sp.name})` : "Data"}</small>
                      </span>
                    </label>
                  );
                })}
              </div>
            </div>
          )}

          {selectedStack && (selectedStack.own ? (
            <p class="bk-hint">OpsDesk does not stop its own stack while backing up.</p>
          ) : (
            <div class="field">
              <label class="bk-key-tick">
                <input
                  type="checkbox"
                  checked={stop}
                  disabled={busy}
                  onChange={(e) => setStop(e.currentTarget.checked)}
                />
                <span>
                  Stop it briefly while the last changes are copied (safest for databases)
                  <br />
                  <small class="bk-hint">Usually down for under a minute. Always started again afterwards.</small>
                </span>
              </label>
            </div>
          ))}
        </>
      )}

      {step === "folders" && (
        <FoldersStep
          server={selectedServer}
          found={found}
          looking={finding}
          error={findErr}
          retry={() => setAgain((n) => n + 1)}
          paths={paths}
          setPaths={setPaths}
          hadRoot={hadRoot}
          busy={busy}
          skipRemade={skipRemade}
          setSkipRemade={setSkipRemade}
          extra={extraExcludeText}
          setExtra={setExtraExcludeText}
          asStack={editing ? undefined : (name) => {
            setKind("stack");
            setStack(name);
            setSeenAll(false);
            go("stack");
          }}
        />
      )}

      {step === "where" && (
        <>
      <div class="field">
        <span>Where</span>
        <div class="bk-inline">
          <select value={placeId} onChange={(e) => setPlaceId(e.currentTarget.value)} disabled={busy}>
            {localPlaces.length === 0 && <option value="">No place added yet</option>}
            {localPlaces.map((pl) => (
              <option key={pl.id} value={pl.id}>
                {pl.host_name}: {pl.path} ({sameDisk(pl.id) ? "same disk, not possible" : `${fmtSize(pl.free)} free`})
              </option>
            ))}
          </select>
          <button type="button" class="bt" disabled={busy} onClick={() => void addAnotherPlace()}>
            <Plus size={14} aria-hidden="true" /> Another place
          </button>
        </div>
      </div>

      <div class="bk-when">
        <label class="field">
          <span>When</span>
          <select value={every} onChange={(e) => setEvery(e.currentTarget.value as PlanEvery)} disabled={busy}>
            <option value="day">Every day</option>
            <option value="week">Every week</option>
          </select>
        </label>
        {every === "week" && (
          <label class="field">
            <span>Day</span>
            <select value={String(weekday)} onChange={(e) => setWeekday(Number(e.currentTarget.value))} disabled={busy}>
              {WEEKDAYS.map((day, idx) => (
                <option key={day} value={String(idx)}>{day}</option>
              ))}
            </select>
          </label>
        )}
        <label class="field">
          <span>At</span>
          <input type="time" value={at} onInput={(e) => setAt(e.currentTarget.value)} required disabled={busy} />
        </label>
      </div>

          {place && kind === "folders" && size.bytes > place.free && (
            <p class="bk-warnbox">These folders are {fmtSize(size.bytes)}, and this place has {fmtSize(place.free)} free. The first copy may not fit.</p>
          )}
          <details class="bk-more">
            <summary>Copies to keep: {fmtKeep({ daily, weekly, monthly })}</summary>
        <div class="bk-keep">
          <label class="field">
            <span>Daily</span>
            <input type="number" min="0" max="365" value={daily} onInput={(e) => setDaily(Number(e.currentTarget.value))} disabled={busy} />
          </label>
          <label class="field">
            <span>Weekly</span>
            <input type="number" min="0" max="104" value={weekly} onInput={(e) => setWeekly(Number(e.currentTarget.value))} disabled={busy} />
          </label>
          <label class="field">
            <span>Monthly</span>
            <input type="number" min="0" max="120" value={monthly} onInput={(e) => setMonthly(Number(e.currentTarget.value))} disabled={busy} />
          </label>
        </div>
          </details>
        </>
      )}

      {step === "check" && (
        <>
      <label class="field">
        <span>Name</span>
        <input
          type="text"
          value={name}
          onInput={(e) => {
            setNameTouched(true);
            setName(e.currentTarget.value);
          }}
          placeholder="For example: Photos or Nextcloud"
          autoComplete="off"
          required
          disabled={busy}
        />
      </label>

          <dl class="bk-sum">
            {steps.slice(0, -1).filter((s) => !editing || s !== "what").map((s) => (
              <div key={s}>
                <dt>{s === "what" ? "What" : s === "where" ? "Where and when" : s === "stack" ? "Stack" : "Folders"}</dt>
                <dd>
                  {s === "what" && (kind === "opsdesk" ? "OpsDesk itself" : `${kind === "stack" ? "A Docker stack" : "Folders"} on ${selectedServer?.name ?? "a server"}`)}
                  {s === "stack" && `${stack}${selectedStack?.own || !stop ? "" : ", stopped briefly while the last changes are copied"}`}
                  {s === "folders" && (
                    <>
                      <span class="bk-mono">{paths.join(", ")}</span>
                      {size.bytes > 0 && ` (${size.more ? "more than " : "about "}${fmtSize(size.bytes)})`}
                    </>
                  )}
                  {s === "where" && (
                    <>
                      {place ? `${place.host_name}: ${place.path}` : "No place chosen"}
                      <br />
                      {fmtSchedule({ every, weekday, at })}. Keeps {fmtKeep({ daily, weekly, monthly })} copies.
                    </>
                  )}
                  {(s === "folders" || s === "stack") && leaves.length > 0 && <small>Leaves out <span class="bk-mono">{leaves.join(", ")}</span></small>}
                </dd>
                <button type="button" class="linkish" disabled={busy} aria-label={`Change: ${STEP_TITLE[s]}`} onClick={() => go(s)}>Change</button>
              </div>
            ))}
          </dl>
        </>
      )}

      {err && <p class="bk-err" role="alert">{err}</p>}
      <div class="bk-actions">
        {onCancel && (
          <button type="button" class="bt bk-wiz-cancel" disabled={busy} onClick={onCancel}>Cancel</button>
        )}
        {num > 1 && !(editing && (step === "check" || num === 2)) && (
          <button type="button" class="bt" disabled={busy} onClick={() => go(steps[num - 2])}>Back</button>
        )}
        <button type="submit" class="btn" disabled={busy || (step === "folders" && finding)}>
          {busy ? "Saving…" : step === "check" ? submitLabel || (editing ? "Save changes" : "Save backup") : "Next"}
        </button>
      </div>
    </form>
  );
}

/** Opens the Add / Change backup modal. */
export function openPlanForm(opts: {
  places: Place[];
  editing?: Plan;
  prefill?: PlanPrefill;
  onSaved?: (id: string) => void;
}): Promise<string | undefined> {
  const title = opts.editing ? `Change ${opts.editing.name}` : "Add backup";
  return ask<string>(title, (close) => (
    <div class="bk-form-wide">
      <PlanForm
        places={opts.places}
        editing={opts.editing}
        prefill={opts.prefill}
        onSaved={(id) => {
          opts.onSaved?.(id);
          close(id);
        }}
        onCancel={() => close()}
      />
    </div>
  ));
}
