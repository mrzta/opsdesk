// Folder picker dialog for managed Linux servers (reuses files.list, falls back to typing a path).
import { ChevronRight, Folder } from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { ask } from "../../modal";
import { filesPlace, type Device } from "../../types";
import { backupErr } from "./data";

type Listed = { path: string; entries: { kind: string; name: string }[] };

function splitCrumbs(path: string): { label: string; path: string }[] {
  const clean = path.replace(/\/+$/, "") || "/";
  if (clean === "/") return [{ label: "/", path: "/" }];
  const parts = clean.split("/").filter(Boolean);
  const out: { label: string; path: string }[] = [{ label: "/", path: "/" }];
  let acc = "";
  for (const part of parts) {
    acc += "/" + part;
    out.push({ label: part, path: acc });
  }
  return out;
}

function FolderPicker({ device, initial, close }: { device: Device; initial: string; close: (v?: string) => void }) {
  const spot = device.this_server ? { kind: "local" as const, cid: "" } : filesPlace(device);
  const canBrowse = !!spot && (spot.kind === "local" || spot.kind === "sftp");
  const [dir, setDir] = useState(() => (initial.startsWith("/") ? initial.replace(/\/+$/, "") || "/" : "/"));
  const [typed, setTyped] = useState(initial || "/");
  const [folders, setFolders] = useState<string[] | null>(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    if (!canBrowse || !spot) return;
    let alive = true;
    setFolders(null);
    setErr("");
    const queryPath = spot.kind === "local" ? dir.replace(/^\/+/, "") : dir;
    read<Listed>("files.list", { kind: spot.kind, cid: spot.cid, path: queryPath }).then(
      (r) => {
        if (!alive) return;
        const names = r.entries
          .filter((e) => e.kind === "dir")
          .map((e) => e.name)
          .sort((a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" }));
        setFolders(names);
      },
      (e) => {
        if (!alive) return;
        setFolders([]);
        setErr(backupErr(e));
      },
    );
    return () => {
      alive = false;
    };
  }, [canBrowse, spot?.kind, spot?.cid, dir]);

  function open(next: string) {
    setDir(next);
    setTyped(next);
  }

  const whole = /^\/+$/.test(typed.trim());

  function submit(e: Event) {
    e.preventDefault();
    const cleaned = typed.trim();
    if (!cleaned.startsWith("/")) {
      setErr("Enter a full path starting with /.");
      return;
    }
    if (whole) {
      setErr("Choose a folder inside /, not the whole server.");
      return;
    }
    close(cleaned);
  }

  const crumbs = splitCrumbs(dir);

  return (
    <form class="bk-form bk-form-mid" onSubmit={submit}>
      <p>Choose a folder on <strong>{device.name}</strong>.</p>
      <label class="field">
        <span>Folder path</span>
        <input
          type="text"
          value={typed}
          onInput={(e) => setTyped(e.currentTarget.value)}
          placeholder="/var/lib/my-app"
          autoComplete="off"
          spellcheck={false}
        />
      </label>
      {canBrowse && (
        <>
          <nav class="bk-crumbs" aria-label="Folder path">
            {crumbs.map((c, i) => (
              <span key={c.path} class="bk-inline">
                {i > 0 && <ChevronRight size={13} aria-hidden="true" />}
                <button
                  type="button"
                  aria-current={i === crumbs.length - 1 ? "page" : undefined}
                  onClick={() => open(c.path)}
                >
                  {c.label}
                </button>
              </span>
            ))}
          </nav>
          {err && <p class="bk-hint" role="alert">Could not list folders here: {err} You can still type the full path above.</p>}
          {folders === null && <p class="bk-muted" role="status">Reading folders…</p>}
          {folders !== null && folders.length === 0 && !err && <p class="bk-muted">No subfolders here.</p>}
          {folders !== null && folders.length > 0 && (
            <ul class="bk-browse" aria-label="Folders">
              {folders.map((name) => {
                const next = dir === "/" ? `/${name}` : `${dir}/${name}`;
                return (
                  <li key={next}>
                    <button type="button" class="bk-browse-open" onClick={() => open(next)}>
                      <Folder size={16} aria-hidden="true" />
                      <span class="bk-browse-name">{name}</span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </>
      )}
      <div class="bk-actions">
        <button type="button" class="bt" onClick={() => close()}>Cancel</button>
        <button type="submit" class="btn" disabled={whole}>Use this folder</button>
      </div>
    </form>
  );
}

/** Opens the folder picker modal and returns the chosen path, or undefined if cancelled. */
export function pickFolder(device: Device, initial = "/"): Promise<string | undefined> {
  return ask<string>(`Pick a folder on ${device.name}`, (close) => (
    <FolderPicker device={device} initial={initial} close={close} />
  ));
}
