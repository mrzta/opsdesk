// Add or change a backup plan. Also used as step 2 of first-time setup.
import { Plus, Trash2 } from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import { call, read } from "../../api";
import { ask } from "../../modal";
import { useDevices } from "../../store";
import { backupErr, fmtSize, linuxServers, loadBackups, unprotectedStacks } from "./data";
import { pickFolder } from "./folder-picker";
import { openAddPlace } from "./place-modal";
import type { LookResult, Place, Plan, PlanEvery, PlanFormInput, PlanKind, PlanSaveResult } from "./types";
import { WEEKDAYS } from "./types";

const KINDS: { id: PlanKind; title: string; hint: string }[] = [
  { id: "stack", title: "Docker stack", hint: "One app: its settings and all of its data." },
  { id: "folders", title: "Folders", hint: "Chosen folders on one Linux server." },
  { id: "opsdesk", title: "OpsDesk itself", hint: "Settings, devices, keys and backup plans." },
];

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
  const [paths, setPaths] = useState<string[]>(editing?.paths ?? []);
  const [newPath, setNewPath] = useState("");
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

  function addFolder(raw: string) {
    const cleaned = raw.trim();
    if (!cleaned) return;
    if (!cleaned.startsWith("/")) {
      setErr("Folder paths must start with /.");
      return;
    }
    if (/^\/+$/.test(cleaned)) {
      setErr("The whole server (/) cannot be chosen as one folder. Choose folders inside it, such as /etc or /home.");
      return;
    }
    setErr("");
    setPaths((prev) => (prev.includes(cleaned) ? prev : [...prev, cleaned]));
    setNewPath("");
  }

  async function browseFolder() {
    if (!selectedServer) return;
    const picked = await pickFolder(selectedServer, newPath.trim() || "/");
    if (picked) addFolder(picked);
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
    setErr("");
    const cleanedName = name.trim();
    if (!cleanedName) {
      setErr("Give this backup a name.");
      return;
    }
    if (!placeId) {
      setErr("Choose where the copies should go.");
      return;
    }
    if (kind !== "opsdesk" && !hostId) {
      setErr("Choose a server.");
      return;
    }
    if (kind === "stack" && !stack) {
      setErr("Choose a Docker stack.");
      return;
    }
    if (kind === "folders" && paths.length === 0) {
      setErr("Add at least one folder to back up.");
      return;
    }
    const extraExcludes = parseLines(extraExcludeText);
    const exclude = kind === "stack"
      ? [...new Set([...excludedStackPaths, ...extraExcludes])]
      : extraExcludes;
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

  return (
    <form class="bk-form" onSubmit={submit}>
      {err && <p class="bk-err" role="alert">{err}</p>}

      {!editing && (
        <div class="field">
          <span>What</span>
          <div class="bk-choices" role="group" aria-label="What to back up">
            {KINDS.map((k) => (
              <button
                key={k.id}
                type="button"
                class="bk-choice"
                aria-pressed={kind === k.id}
                disabled={busy}
                onClick={() => setKind(k.id)}
              >
                <strong>{k.title}</strong>
                <small>{k.hint}</small>
              </button>
            ))}
          </div>
        </div>
      )}

      {kind === "opsdesk" && (
        <p>OpsDesk copies its own settings, devices, keys and backup plans as one encrypted file.</p>
      )}

      {kind !== "opsdesk" && (
        <label class="field">
          <span>Machine</span>
          <select
            value={hostId}
            disabled={busy || !!editing}
            onChange={(e) => {
              setHostId(e.currentTarget.value);
              setStack("");
              setExcludedStackPaths([]);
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

      {kind === "stack" && (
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
                {look.stacks.length === 0 && <option value="">None on this machine. Choose Folders above, or another machine.</option>}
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

      {kind === "folders" && (
        <div class="field">
          <span>Folders</span>
          {paths.length > 0 && (
            <ul class="bk-paths" aria-label="Chosen folders">
              {paths.map((p) => (
                <li key={p}>
                  <span>{p}</span>
                  <button
                    type="button"
                    class="xbtn"
                    aria-label={`Remove ${p}`}
                    disabled={busy}
                    onClick={() => setPaths((prev) => prev.filter((x) => x !== p))}
                  >
                    <Trash2 size={14} aria-hidden="true" />
                  </button>
                </li>
              ))}
            </ul>
          )}
          <div class="bk-inline">
            <input
              type="text"
              value={newPath}
              onInput={(e) => setNewPath(e.currentTarget.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  addFolder(newPath);
                }
              }}
              placeholder="/var/lib/my-folder"
              autoComplete="off"
              spellcheck={false}
              disabled={busy}
            />
            <button type="button" class="bt" disabled={busy || !selectedServer} onClick={() => void browseFolder()}>
              Browse…
            </button>
            <button type="button" class="bt" disabled={busy || !newPath.trim()} onClick={() => addFolder(newPath)}>
              <Plus size={14} aria-hidden="true" /> Add
            </button>
          </div>
        </div>
      )}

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

      <div class="field">
        <span>Where</span>
        <div class="bk-inline">
          <select value={placeId} onChange={(e) => setPlaceId(e.currentTarget.value)} disabled={busy}>
            {localPlaces.length === 0 && <option value="">No place added yet</option>}
            {localPlaces.map((pl) => (
              <option key={pl.id} value={pl.id}>
                {pl.host_name}: {pl.path} ({fmtSize(pl.free)} free)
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

      <p class="bk-hint">Keep {daily} daily, {weekly} weekly, {monthly} monthly copies.</p>

      <details class="bk-more">
        <summary>More options</summary>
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
        {kind !== "opsdesk" && (
          <label class="field">
            <span>Leave out (one folder or pattern on each line)</span>
            <textarea
              rows={3}
              value={extraExcludeText}
              onInput={(e) => setExtraExcludeText(e.currentTarget.value)}
              placeholder="*.tmp&#10;/var/cache"
              disabled={busy}
            />
          </label>
        )}
      </details>

      <div class="bk-actions">
        {onCancel && (
          <button type="button" class="bt" disabled={busy} onClick={onCancel}>
            Cancel
          </button>
        )}
        <button type="submit" class="btn" disabled={busy || !placeId}>
          {busy ? "Saving…" : submitLabel || (editing ? "Save changes" : "Save backup")}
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
