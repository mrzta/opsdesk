// Reading the vault: folders, the list of entries, and one entry. Nothing here changes the vault itself.
import type { ComponentChildren } from "preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { Check, ChevronRight, Copy, Download, ExternalLink, Eye, EyeOff, Folder, KeyRound, MoreHorizontal, Star, Trash2, Clock, User } from "lucide-preact";
import { useDismiss } from "../../dismiss";
import { safeHttpUrl } from "./crypto";
import type { VaultEntry, VaultGroup, VaultSnapshot } from "./types";

export type CopyFn = (label: string, value: string, secret: boolean) => void;

const live = (snap: VaultSnapshot) => snap.groups.filter((g) => g.id !== snap.rootGroupId && !g.inRecycleBin);

/** Imported folders are often called "Personal/Money": only the last part is the name, the rest is where it sits. */
export const leafName = (g: VaultGroup) => g.name.split("/").filter(Boolean).pop() ?? g.name;

/** Where a folder sits, without saying a name twice: "Personal / Personal/Money" is "Personal / Money". */
export const folderPath = (g: VaultGroup) =>
  g.pathLabel.split("/").map((p) => p.trim()).filter((p, i, all) => p && p !== all[i - 1]).join(" / ");

/** A folder and everything inside it. */
export function withSubfolders(snap: VaultSnapshot, id: string): Set<string> {
  const found = new Set([id]);
  // Groups come parent first, so one pass is enough.
  for (const g of snap.groups) if (g.parentId && found.has(g.parentId) && !g.inRecycleBin) found.add(g.id);
  return found;
}

function Row({ on, icon, name, count, depth = 0, title, onPick }: { on: boolean; icon: ComponentChildren; name: string; count?: number; depth?: number; title?: string; onPick: () => void }) {
  return (
    <button type="button" class={`pw-folder d${Math.min(depth, 3)}${on ? " on" : ""}`} aria-current={on ? "true" : undefined} title={title} onClick={onPick}>
      {icon}
      <span class="pw-foldername">{name}</span>
      {count !== undefined && <span class="pw-num">{count}</span>}
    </button>
  );
}

export function Folders({ snap, filter, onFilter }: { snap: VaultSnapshot; filter: string; onFilter: (id: string) => void }) {
  const kept = snap.entries.filter((e) => !e.inRecycleBin);
  const favourites = kept.filter((e) => e.favorite).length;
  const expiring = kept.filter((e) => e.expiresAt).length;
  const folders = live(snap);
  const full = folders.filter((g) => g.totalEntryCount > 0);
  const empty = folders.filter((g) => g.totalEntryCount === 0);
  const folder = (g: VaultGroup) => (
    <Row key={g.id} on={filter === g.id} icon={<Folder size={15} aria-hidden="true" />} name={leafName(g)} title={folderPath(g)} depth={g.depth - 1} count={g.totalEntryCount || undefined} onPick={() => onFilter(g.id)} />
  );
  return (
    <nav class="pw-folders" aria-label="Folders">
      <Row on={filter === "all"} icon={<KeyRound size={15} aria-hidden="true" />} name="All" count={kept.length} onPick={() => onFilter("all")} />
      {(favourites > 0 || filter === "favorites") && <Row on={filter === "favorites"} icon={<Star size={15} aria-hidden="true" />} name="Favourites" count={favourites} onPick={() => onFilter("favorites")} />}
      {(expiring > 0 || filter === "expiring") && <Row on={filter === "expiring"} icon={<Clock size={15} aria-hidden="true" />} name="Expiring soon" onPick={() => onFilter("expiring")} />}
      {full.length > 0 && <h2>Folders</h2>}
      {full.map(folder)}
      {empty.length > 0 && (
        <details class="pw-empties" open={empty.some((g) => g.id === filter) || undefined}>
          <summary><ChevronRight size={14} aria-hidden="true" /> {empty.length} empty</summary>
          {empty.map(folder)}
        </details>
      )}
      {snap.recycleBinId && <Row on={filter === "recycle"} icon={<Trash2 size={15} aria-hidden="true" />} name="Recycle Bin" count={snap.entries.length - kept.length || undefined} onPick={() => onFilter("recycle")} />}
    </nav>
  );
}

/** The same folders for a narrow window. */
export function FolderSelect({ snap, filter, onFilter }: { snap: VaultSnapshot; filter: string; onFilter: (id: string) => void }) {
  return (
    <select class="pw-folderselect" aria-label="Folder" value={filter} onChange={(e) => onFilter(e.currentTarget.value)}>
      <option value="all">All passwords</option>
      <option value="favorites">Favourites</option>
      <option value="expiring">Expiring soon</option>
      {live(snap).map((g) => <option key={g.id} value={g.id}>{folderPath(g)}{g.totalEntryCount ? ` (${g.totalEntryCount})` : ""}</option>)}
      {snap.recycleBinId && <option value="recycle">Recycle Bin</option>}
    </select>
  );
}

const site = (url: string) => {
  try {
    return new URL(url).hostname.replace(/^www\./, "");
  } catch {
    return "";
  }
};

export function EntryList({ entries, folders, openId, copied, onOpen, onCopy, select }: {
  entries: VaultEntry[];
  folders: Map<string, string>;
  openId: string;
  copied: string;
  onOpen: (e: VaultEntry) => void;
  onCopy: CopyFn;
  select?: { chosen: Set<string>; toggle: (id: string, on: boolean) => void };
}) {
  return (
    <ul class="pw-list">
      {entries.map((e) => (
        <li key={e.id} class={openId === e.id ? "on" : ""}>
          {select && (
            <input type="checkbox" class="vault-bin-check" aria-label={`Select ${e.title}`} checked={select.chosen.has(e.id)} onChange={(ev) => select.toggle(e.id, ev.currentTarget.checked)} />
          )}
          <button type="button" class="pw-open" aria-current={openId === e.id ? "true" : undefined} onClick={() => onOpen(e)}>
            <span class="pw-letter" aria-hidden="true">{(e.title.replace(/^(www|accounts?|login|auth|my)\./i, "").match(/[\p{L}\p{N}]/u)?.[0] ?? "?").toUpperCase()}</span>
            <span class="pw-who">
              <strong>{e.title || "No title"}{e.favorite && <Star size={12} aria-label="Favourite" />}</strong>
              <span>{e.username || site(e.url) || "No username"}</span>
            </span>
            <span class="pw-in">{folders.get(e.groupId)}</span>
          </button>
          {!select && (
            <span class="pw-quick">
              {e.username && (
                <button type="button" class="pw-icon" title="Copy username" aria-label={`Copy username of ${e.title}`} onClick={() => onCopy(`u:${e.id}`, e.username, false)}>
                  {copied === `u:${e.id}` ? <Check size={16} /> : <User size={16} />}
                </button>
              )}
              {e.password && (
                <button type="button" class="pw-icon" title="Copy password" aria-label={`Copy password of ${e.title}`} onClick={() => onCopy(`p:${e.id}`, e.password, true)}>
                  {copied === `p:${e.id}` ? <Check size={16} /> : <KeyRound size={16} />}
                </button>
              )}
            </span>
          )}
        </li>
      ))}
    </ul>
  );
}

function Fact({ label, value, secret = false, id, copied, onCopy, children }: { label: string; value: string; secret?: boolean; id: string; copied: string; onCopy: CopyFn; children?: ComponentChildren }) {
  const [shown, setShown] = useState(false);
  useEffect(() => setShown(false), [value]);
  return (
    <div class="pw-fact">
      <span class="pw-factname">{label}</span>
      <span class={`pw-value${secret ? " mono" : ""}`}>{secret && !shown ? "••••••••••••" : value}</span>
      <span class="pw-quick">
        {children}
        {secret && (
          <button type="button" class="pw-icon" title={shown ? "Hide" : "Show"} aria-label={`${shown ? "Hide" : "Show"} ${label.toLowerCase()}`} onClick={() => setShown(!shown)}>
            {shown ? <EyeOff size={16} /> : <Eye size={16} />}
          </button>
        )}
        <button type="button" class="pw-icon" title="Copy" aria-label={`Copy ${label.toLowerCase()}`} onClick={() => onCopy(id, value, secret)}>
          {copied === id ? <Check size={16} /> : <Copy size={16} />}
        </button>
      </span>
    </div>
  );
}

/** One entry, to read and copy from. Changing it is a separate step. */
export function EntryView({ entry, folder, totp, weak, copied, onCopy, onDownload }: {
  entry: VaultEntry;
  folder: string;
  totp: { code: string; remaining: number } | null;
  weak: string;
  copied: string;
  onCopy: CopyFn;
  onDownload: (name: string) => void;
}) {
  const url = safeHttpUrl(entry.url);
  const tags = entry.tags.filter((t) => t.toLowerCase() !== "favorite");
  const facts = { copied, onCopy };
  return (
    <>
      <div class="pw-facts">
        {entry.username && <Fact label="Username" value={entry.username} id="user" {...facts} />}
        {entry.password && <Fact label="Password" value={entry.password} secret id="pw" {...facts} />}
        {weak && <div class="pw-weak">{weak}</div>}
        {totp && (
          <Fact label={`One-time code, ${totp.remaining} s left`} value={totp.code} id="totp" {...facts} />
        )}
        {entry.url && (
          <Fact label="Website" value={entry.url} id="url" {...facts}>
            {url && <a class="pw-icon" href={url} target="_blank" rel="noopener noreferrer" title="Open website" aria-label="Open website"><ExternalLink size={16} /></a>}
          </Fact>
        )}
        {entry.customFields.map((c, i) => <Fact key={`${c.name}-${i}`} label={c.name} value={c.value} secret={c.protected} id={`cf-${i}`} {...facts} />)}
      </div>
      {entry.notes && <section class="pw-notes"><h3>Notes</h3><p>{entry.notes}</p></section>}
      {entry.attachments.length > 0 && (
        <section class="pw-notes">
          <h3>Files</h3>
          {entry.attachments.map((a) => <button type="button" class="pw-quiet" key={a.name} onClick={() => onDownload(a.name)}><Download size={15} aria-hidden="true" /> {a.name}</button>)}
        </section>
      )}
      <div class="pw-foot">
        {[folder, tags.join(", "), entry.expiresAt && `Expires ${new Date(entry.expiresAt).toLocaleDateString()}`, entry.updatedAt && `Changed ${new Date(entry.updatedAt).toLocaleDateString()}`].filter(Boolean).join(" · ")}
      </div>
    </>
  );
}

export type MenuLine = { label: string; onPick: () => void; danger?: boolean };

/** Everything that is needed rarely, behind one quiet button. */
export function More({ label, lines, about }: { label: string; lines: MenuLine[]; about?: string[] }) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useDismiss(box, open, () => setOpen(false));
  const facts = useMemo(() => about?.filter(Boolean) ?? [], [about]);
  return (
    <div class="pw-more" ref={box}>
      <button type="button" class="pw-icon" aria-label={label} title={label} aria-expanded={open} onClick={() => setOpen(!open)}><MoreHorizontal size={18} /></button>
      {open && (
        <div class="pw-menu">
          {lines.map((l) => <button type="button" key={l.label} class={l.danger ? "danger" : ""} onClick={() => (setOpen(false), l.onPick())}>{l.label}</button>)}
          {facts.length > 0 && <p>{facts.map((f) => <span key={f}>{f}</span>)}</p>}
        </div>
      )}
    </div>
  );
}
