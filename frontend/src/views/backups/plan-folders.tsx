// The folders step of the backup wizard: what OpsDesk found on the server, ticked where it is worth a copy.
import { Plus, Trash2 } from "lucide-preact";
import { useState } from "preact/hooks";
import type { Device } from "../../types";
import { fmtSize } from "./data";
import { pickFolder } from "./folder-picker";
import type { Suggested, SuggestResult } from "./types";

const GROUPS: { id: Suggested["group"]; title: string }[] = [
  { id: "system", title: "The server itself" },
  { id: "docker", title: "Docker apps" },
  { id: "disk", title: "Other disks" },
];

const within = (path: string, root: string) => path === root || path.startsWith(`${root.replace(/\/+$/, "")}/`);
/** A path as a pattern that matches only itself. */
const exactly = (path: string) => path.replace(/[\\*?[\]]/g, "\\$&");

/** What the chosen folders leave out: folders listed on their own and not ticked, and what can be made again. */
export function leftOut(found: SuggestResult | null, paths: string[], extra: string[], skipRemade: boolean): string[] {
  const own = (found?.items ?? []).filter((i) => paths.includes(i.path)).flatMap((i) => i.leave);
  // Never a folder that is ticked itself, or has one in it: leaving it out would take that one along.
  const safe = [...new Set(own)].filter((x) => !paths.some((p) => within(p, x))).map(exactly);
  const rest = extra.filter((x) => !paths.some((p) => within(p, x)));
  return [...new Set([...safe, ...(skipRemade ? found?.remade ?? [] : []), ...rest])];
}

/** The size of the chosen folders, as far as it is known. */
export function chosenSize(found: SuggestResult | null, paths: string[]): { bytes: number; more: boolean } {
  const known = (found?.items ?? []).filter((i) => paths.includes(i.path));
  return { bytes: known.reduce((n, i) => n + i.bytes, 0), more: known.length < paths.length || known.some((i) => i.partial) };
}

function Row({ item, on, busy, toggle, asStack }: { item: Suggested; on: boolean; busy: boolean; toggle: () => void; asStack?: () => void }) {
  return (
    <li>
      <label class="bk-check-row">
        <input type="checkbox" checked={on} disabled={busy} onChange={toggle} />
        <span>
          <strong>{item.path}</strong>
          <small>
            {item.name ? `${item.name}: ${item.about.toLowerCase()}` : item.about} · {item.partial ? "more than " : ""}{fmtSize(item.bytes)}
          </small>
          {item.plan && <small>Already in the backup {item.plan}.</small>}
        </span>
      </label>
      {item.db && (
        <p class="bk-dbnote">
          Has a {item.db} database at work. A copy taken while it runs may not come back.{" "}
          {item.stack && asStack
            ? <button type="button" class="linkish" disabled={busy} onClick={asStack}>Back up {item.stack} as a Docker stack</button>
            : "Let the database write a dump to a folder, and back up that folder."}
        </p>
      )}
    </li>
  );
}

export function FoldersStep({
  server,
  found,
  looking,
  error,
  retry,
  paths,
  setPaths,
  hadRoot,
  busy,
  skipRemade,
  setSkipRemade,
  extra,
  setExtra,
  asStack,
}: {
  server?: Device;
  found: SuggestResult | null;
  looking: boolean;
  error: string;
  retry: () => void;
  paths: string[];
  setPaths: (next: string[]) => void;
  hadRoot: boolean;
  busy: boolean;
  skipRemade: boolean;
  setSkipRemade: (on: boolean) => void;
  extra: string;
  setExtra: (text: string) => void;
  asStack?: (stack: string) => void;
}) {
  const [typed, setTyped] = useState("");
  const [bad, setBad] = useState("");
  const items = found?.items ?? [];
  const own = paths.filter((p) => !items.some((i) => i.path === p));
  const size = chosenSize(found, paths);

  function add(raw: string) {
    const path = raw.trim().replace(/(.)\/+$/, "$1");
    if (!path) return;
    if (!path.startsWith("/")) return setBad("Folder paths must start with /.");
    if (/^\/+$/.test(path)) return setBad("The whole server (/) cannot be chosen as one folder. Choose folders inside it.");
    setBad("");
    setTyped("");
    if (!paths.includes(path)) setPaths([...paths, path]);
  }

  const toggle = (path: string) => setPaths(paths.includes(path) ? paths.filter((p) => p !== path) : [...paths, path]);

  return (
    <>
      {hadRoot && (
        <div class="bk-warnbox">
          <p>
            This backup had the whole server (/) as its folder, and that never works: / also has running programs and the copies themselves in it.
            Choose the folders that matter here instead.
          </p>
        </div>
      )}
      {looking && <p class="bk-muted" role="status">Looking at what is on {server?.name || "the server"}. This can take a minute…</p>}
      {error && (
        <p class="bk-err" role="alert">
          {error} <button type="button" class="linkish" onClick={retry}>Try again</button>
        </p>
      )}
      {found && (
        <p>
          {items.length
            ? "Found on this server. Ticked is what you would miss after a crash. Programs, Docker images and logs are not listed: they come back by themselves."
            : "Nothing found that stands out. Add your folders below."}
        </p>
      )}
      {GROUPS.map((g) => {
        const rows = items.filter((i) => i.group === g.id);
        if (!rows.length) return null;
        return (
          <section key={g.id} class="bk-found" aria-label={g.title}>
            <h3>{g.title}</h3>
            <ul>
              {rows.map((i) => (
                <Row key={i.path} item={i} on={paths.includes(i.path)} busy={busy} toggle={() => toggle(i.path)}
                  asStack={asStack && (() => asStack(i.stack))} />
              ))}
            </ul>
          </section>
        );
      })}

      {!looking && (
        <div class="field">
          <span>{items.length ? "Another folder" : "Folder"}</span>
          {own.length > 0 && (
            <ul class="bk-paths" aria-label="Folders you added">
              {own.map((p) => (
                <li key={p}>
                  <span>{p}</span>
                  <button type="button" class="xbtn" aria-label={`Remove ${p}`} disabled={busy} onClick={() => toggle(p)}>
                    <Trash2 size={14} aria-hidden="true" />
                  </button>
                </li>
              ))}
            </ul>
          )}
          <div class="bk-inline">
            <input
              type="text"
              value={typed}
              aria-label="Folder path"
              onInput={(e) => setTyped(e.currentTarget.value)}
              onKeyDown={(e) => {
                if (e.key !== "Enter") return;
                e.preventDefault();
                add(typed);
              }}
              placeholder="/path/to/folder"
              autoComplete="off"
              autoCapitalize="none"
              spellcheck={false}
              disabled={busy}
            />
            <button type="button" class="bt" disabled={busy || !server} onClick={() => server && void pickFolder(server, typed.trim() || "/").then((p) => p && add(p))}>
              Browse…
            </button>
            <button type="button" class="bt" disabled={busy || !typed.trim()} onClick={() => add(typed)}>
              <Plus size={14} aria-hidden="true" /> Add
            </button>
          </div>
          {bad && <p class="bk-err" role="alert">{bad}</p>}
        </div>
      )}

      {!looking && (
        <details class="bk-more">
          <summary>Leave something out</summary>
          {!!found?.remade.length && (
            <label class="bk-check-row">
              <input type="checkbox" checked={skipRemade} disabled={busy} onChange={(e) => setSkipRemade(e.currentTarget.checked)} />
              <span>
                Caches and downloaded packages, which can be made again
                <small>{found.remade.join(", ")}</small>
              </span>
            </label>
          )}
          <label class="field">
            <span>Folders or patterns, one on each line</span>
            <textarea rows={3} value={extra} onInput={(e) => setExtra(e.currentTarget.value)} placeholder="*.tmp" disabled={busy} />
          </label>
        </details>
      )}

      {!looking && (
        <p class="bk-total" role="status">
          {paths.length === 0
            ? "No folder chosen yet."
            : `${paths.length === 1 ? "1 folder" : `${paths.length} folders`}${size.bytes ? `, ${size.more ? "more than " : "about "}${fmtSize(size.bytes)}` : ""}`}
        </p>
      )}
    </>
  );
}
