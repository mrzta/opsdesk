// Restore modal: download OpsDesk's own file, or restore a whole copy / chosen files.
import { ChevronRight, Download, File, Folder } from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import { call, fetchRaw, read } from "../../api";
import { confirmed } from "../../confirm-you";
import { ask } from "../../modal";
import { decode } from "../../router";
import { useDevices } from "../../store";
import { backupErr, fmtSize, fmtTime, linuxServers, loadBackups } from "./data";
import type { CopyItem, ListEntry, ListResult, Plan, RestoreResult } from "./types";

function crumbsFor(dir: string): { label: string; dir: string }[] {
  const clean = dir.replace(/\/+$/, "") || "/";
  if (clean === "/") return [{ label: "/", dir: "/" }];
  const parts = clean.split("/").filter(Boolean);
  const out = [{ label: "/", dir: "/" }];
  let acc = "";
  for (const part of parts) {
    acc += "/" + part;
    out.push({ label: part, dir: acc });
  }
  return out;
}

function fileNameFromDisposition(header: string, fallback: string): string {
  const match = /filename\*=UTF-8''([^;]+)|filename="?([^";]+)/i.exec(header);
  return match ? decode(match[1] ?? match[2]) : fallback;
}

export async function downloadOpsdeskCopy(planId: string, copyId: string): Promise<void> {
  const url = `/api/v1/files/backup-plans/${encodeURIComponent(planId)}/${encodeURIComponent(copyId)}`;
  const { blob, disposition } = await confirmed(() =>
    fetchRaw(url, { method: "GET" }, async (r) => ({
      blob: await r.blob(),
      disposition: r.headers.get("Content-Disposition") ?? "",
    })),
  );
  const name = fileNameFromDisposition(disposition, `opsdesk-backup-${copyId.slice(0, 8)}.tar.gz`);
  const href = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = href;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(href), 1500);
}

function RestoreOpsdesk({
  plan,
  copies,
  initialCopy,
  close,
}: {
  plan: Plan;
  copies: CopyItem[];
  initialCopy: string;
  close: () => void;
}) {
  const [copyId, setCopyId] = useState(initialCopy || copies[0]?.id || "");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  async function download() {
    if (!copyId) return;
    setBusy(true);
    setErr("");
    try {
      await downloadOpsdeskCopy(plan.id, copyId);
    } catch (e) {
      setErr(backupErr(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div class="bk-form bk-form-mid">
      <p>
        OpsDesk backups are downloaded as one file. To put it back, open OpsDesk on the new server and upload this file in its setup screen or settings, then enter your recovery key if asked.
      </p>
      {copies.length > 0 && (
        <label class="field">
          <span>Copy</span>
          <select value={copyId} onChange={(e) => setCopyId(e.currentTarget.value)} disabled={busy}>
            {copies.map((c) => (
              <option key={c.id} value={c.id}>
                {fmtTime(c.time)} · {fmtSize(c.bytes)}
              </option>
            ))}
          </select>
        </label>
      )}
      {err && <p class="bk-err" role="alert">{err}</p>}
      <div class="bk-actions">
        <button type="button" class="bt" disabled={busy} onClick={close}>Close</button>
        <button type="button" class="btn" disabled={busy || !copyId} onClick={() => void download()}>
          <Download size={15} aria-hidden="true" />
          <span>{busy ? "Preparing…" : "Download the file"}</span>
        </button>
      </div>
    </div>
  );
}

function defaultTarget(plan: Plan): string {
  const slug = plan.name.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "") || "backup";
  return `/var/backups/restore-${slug}`;
}

function RestoreFiles({
  plan,
  copies,
  initialCopy,
  close,
}: {
  plan: Plan;
  copies: CopyItem[];
  initialCopy: string;
  close: (ok?: boolean) => void;
}) {
  const { devices } = useDevices();
  const servers = linuxServers(devices);

  const [copyId, setCopyId] = useState(initialCopy || copies[0]?.id || "");
  const [scope, setScope] = useState<"all" | "chosen">("all");
  const [dir, setDir] = useState("/");
  const [entries, setEntries] = useState<ListEntry[] | null>(null);
  const [more, setMore] = useState(false);
  const [listErr, setListErr] = useState("");
  const [picked, setPicked] = useState<string[]>([]);

  const [mode, setMode] = useState<"new" | "in_place">("new");
  const [hostId, setHostId] = useState(plan.host_id || servers[0]?.host_id || "");
  const [target, setTarget] = useState(defaultTarget(plan));
  const [confirmName, setConfirmName] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  useEffect(() => {
    if (scope !== "chosen" || !copyId) return;
    let alive = true;
    setEntries(null);
    setListErr("");
    setMore(false);
    read<ListResult>("backup_plans.list", { id: plan.id, copy: copyId, dir }).then(
      (r) => {
        if (!alive) return;
        setEntries(r.entries);
        setMore(r.more);
      },
      (e) => {
        if (!alive) return;
        setEntries([]);
        setListErr(backupErr(e));
      },
    );
    return () => {
      alive = false;
    };
  }, [scope, plan.id, copyId, dir]);

  function togglePick(path: string, checked: boolean) {
    setPicked((prev) => {
      const rest = prev.filter((x) => x !== path);
      return checked ? [...rest, path] : rest;
    });
  }

  async function submit(e: Event) {
    e.preventDefault();
    setErr("");
    if (!copyId) {
      setErr("Choose a copy to restore.");
      return;
    }
    if (scope === "chosen" && picked.length === 0) {
      setErr("Tick at least one file or folder to restore.");
      return;
    }
    const inPlace = mode === "in_place";
    if (!inPlace && !target.trim().startsWith("/")) {
      setErr("Enter a full folder path starting with /.");
      return;
    }
    if (inPlace && confirmName.trim() !== plan.name) {
      setErr(`Type "${plan.name}" to confirm putting it back in place.`);
      return;
    }
    setBusy(true);
    try {
      await call<RestoreResult>("backup_plans.restore", {
        id: plan.id,
        copy: copyId,
        include: scope === "chosen" ? picked : [],
        host_id: inPlace ? plan.host_id : hostId,
        target: inPlace ? "" : target.trim(),
        in_place: inPlace,
        confirm: inPlace ? confirmName.trim() : "",
      });
      await loadBackups();
      close(true);
    } catch (e2) {
      setErr(backupErr(e2));
    } finally {
      setBusy(false);
    }
  }

  const crumbs = crumbsFor(dir);

  return (
    <form class="bk-form bk-form-wide" onSubmit={submit}>
      {err && <p class="bk-err" role="alert">{err}</p>}

      <label class="field">
        <span>Copy</span>
        <select
          value={copyId}
          disabled={busy}
          onChange={(e) => {
            setCopyId(e.currentTarget.value);
            setDir("/");
            setPicked([]);
          }}
        >
          {copies.map((c) => (
            <option key={c.id} value={c.id}>
              {fmtTime(c.time)} · {fmtSize(c.bytes)} · {c.files.toLocaleString("en-US")} files
            </option>
          ))}
        </select>
      </label>

      <div class="field">
        <span>What to restore</span>
        <div class="bk-choices" role="group" aria-label="What to restore">
          <button type="button" class="bk-choice" aria-pressed={scope === "all"} disabled={busy} onClick={() => setScope("all")}>
            <strong>Everything</strong>
            <small>Every file in this copy.</small>
          </button>
          <button type="button" class="bk-choice" aria-pressed={scope === "chosen"} disabled={busy} onClick={() => setScope("chosen")}>
            <strong>Chosen files</strong>
            <small>Browse and tick what you need.</small>
          </button>
        </div>
      </div>

      {scope === "chosen" && (
        <div class="field">
          <nav class="bk-crumbs" aria-label="Folder in copy">
            {crumbs.map((c, i) => (
              <span key={c.dir} class="bk-inline">
                {i > 0 && <ChevronRight size={13} aria-hidden="true" />}
                <button
                  type="button"
                  aria-current={i === crumbs.length - 1 ? "page" : undefined}
                  onClick={() => setDir(c.dir)}
                >
                  {c.label}
                </button>
              </span>
            ))}
          </nav>
          {listErr && <p class="bk-err" role="alert">{listErr}</p>}
          {entries === null && <p class="bk-muted" role="status">Reading files in this copy…</p>}
          {entries !== null && entries.length === 0 && !listErr && <p class="bk-muted">This folder is empty.</p>}
          {entries !== null && entries.length > 0 && (
            <ul class="bk-browse" aria-label="Files in copy">
              {entries.map((it) => {
                const checked = picked.includes(it.path);
                return (
                  <li key={it.path}>
                    <input
                      type="checkbox"
                      checked={checked}
                      aria-label={`Select ${it.name}`}
                      disabled={busy}
                      onChange={(e) => togglePick(it.path, e.currentTarget.checked)}
                    />
                    {it.kind === "folder" ? (
                      <button type="button" class="bk-browse-open" onClick={() => setDir(it.path)}>
                        <Folder size={16} aria-hidden="true" />
                        <span class="bk-browse-name">{it.name}</span>
                      </button>
                    ) : (
                      <span class="bk-browse-open">
                        <File size={16} aria-hidden="true" />
                        <span class="bk-browse-name">{it.name}</span>
                      </span>
                    )}
                    <span class="bk-browse-size">{it.kind === "file" ? fmtSize(it.size) : ""}</span>
                  </li>
                );
              })}
            </ul>
          )}
          {more && <p class="bk-hint">Showing the first 1,000 items in this folder.</p>}
          {picked.length > 0 && (
            <div class="bk-picked" aria-label="Selected paths">
              {picked.map((p) => (
                <span key={p} class="bk-tag">
                  <span>{p}</span>
                  <button type="button" aria-label={`Remove ${p}`} onClick={() => togglePick(p, false)}>×</button>
                </span>
              ))}
            </div>
          )}
        </div>
      )}

      <div class="field">
        <span>Where</span>
        <div class="bk-choices" role="group" aria-label="Where to restore">
          <button type="button" class="bk-choice" aria-pressed={mode === "new"} disabled={busy} onClick={() => setMode("new")}>
            <strong>Into a new folder</strong>
            <small>Safe: leaves what is there now untouched.</small>
          </button>
          <button type="button" class="bk-choice" aria-pressed={mode === "in_place"} disabled={busy} onClick={() => setMode("in_place")}>
            <strong>Put it back in place</strong>
            <small>Replaces what is there now.</small>
          </button>
        </div>
      </div>

      {mode === "new" ? (
        <>
          <label class="field">
            <span>Machine</span>
            <select value={hostId} onChange={(e) => setHostId(e.currentTarget.value)} disabled={busy}>
              {servers.map((d) => (
                <option key={d.host_id} value={d.host_id}>
                  {d.name}{d.this_server ? " (this server)" : ""}
                </option>
              ))}
            </select>
          </label>
          <label class="field">
            <span>New folder</span>
            <input
              type="text"
              value={target}
              onInput={(e) => setTarget(e.currentTarget.value)}
              placeholder="/var/backups/restore"
              autoComplete="off"
              spellcheck={false}
              required
              disabled={busy}
            />
          </label>
        </>
      ) : (
        <div class="bk-badbox" role="alert">
          <p>
            <strong>This replaces what is there now</strong>
            {plan.kind === "stack" ? " and stops the stack while files are put back." : "."}
          </p>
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
          class={mode === "in_place" ? "btn danger" : "btn"}
          disabled={busy || !copyId || (mode === "in_place" && confirmName.trim() !== plan.name)}
        >
          {busy ? "Starting…" : mode === "in_place" ? "Put back in place" : "Restore"}
        </button>
      </div>
    </form>
  );
}

/** Opens the Restore modal for a plan (and optionally a specific copy). */
export function openRestoreModal(plan: Plan, copies: CopyItem[], initialCopy = ""): Promise<boolean | undefined> {
  if (plan.kind === "opsdesk") {
    return ask<boolean>(`Download ${plan.name}`, (close) => (
      <RestoreOpsdesk plan={plan} copies={copies} initialCopy={initialCopy} close={() => close()} />
    ));
  }
  return ask<boolean>(`Restore ${plan.name}`, (close) => (
    <RestoreFiles plan={plan} copies={copies} initialCopy={initialCopy} close={close} />
  ));
}
