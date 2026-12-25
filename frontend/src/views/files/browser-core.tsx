// File-browser helpers for item kinds, names, previews and saved layout.
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { read } from "../../api";
import { errMessage } from "../network/common";
import { imageName } from "./explorer";
import { nameOf, type Place } from "./ops";
import { save, saved } from "../../storage";

const PAGES_AT_ONCE = 3; // of 1000 files each; more on request
const THUMB_MAX = 1024 * 1024;

export type Item = { id: string; name: string; dir: boolean; size: number; modified: number; mode?: string; owner?: string; link?: string; dead?: boolean };
export type Listed = { path: string; label: string; entries: { name: string; kind: string; size: number; modified: number; mode: string; owner: string; link: string }[] };
export type Reply = {
  conn: { name: string };
  error: string;
  versioning: string;
  listing: { folders: string[]; objects: { key: string; size: number; modified: string }[]; next: string } | null;
};
export type Shown = { prefix: string; items: Item[]; next: string; conn: string; versioned: boolean };
export const focusAll = (el: HTMLInputElement | null) => {
  if (!el || document.activeElement === el) return;
  el.focus();
  el.select();
};

export type SortKey = "name" | "modified" | "type" | "size";
export type Hit = { kind: string; name: string; path: string; size: number; modified: string | number };

const TYPES: Record<string, string> = {
  txt: "Text document", log: "Log file", md: "Markdown document", pdf: "PDF document", csv: "CSV table", json: "JSON file", zip: "Zip archive", gz: "Compressed archive",
  zst: "Compressed archive", tar: "Archive", conf: "Settings file", ini: "Settings file", yml: "YAML file", yaml: "YAML file", sh: "Shell script", py: "Python script",
};
export function typeOf(i: { name: string; dir: boolean; link?: string; dead?: boolean }): string {
  if (i.dead) return "Broken or outside link";
  if (i.dir) return i.link ? "Link to a folder" : "Folder";
  const ext = /[^.]\.([^.]+)$/.exec(i.name)?.[1]?.toLowerCase() ?? "";
  return TYPES[ext] ?? (imageName(i.name) ? `${ext.toUpperCase()} image` : ext && ext.length <= 8 ? `${ext.toUpperCase()} file` : "File");
}
const photo = (name: string) => /\.(png|jpe?g|gif|webp)$/i.test(name);
const readable = (name: string) => photo(name) || /\.(txt|md|csv|json|ya?ml|log|conf|xml|ini|sh|py|js|ts)$/i.test(name);
export const editable = (i: Item) => !i.dir && !i.dead && readable(i.name) && !photo(i.name) && i.size <= THUMB_MAX;
export const ms = (t: string | number) => (typeof t === "number" ? t * 1000 : t ? Date.parse(t) || 0 : 0);
export { THUMB_MAX, photo, readable };

export function useSaved<T extends string>(key: string, first: T): [T, (v: T) => void] {
  const [v, set] = useState<T>(() => (saved(key) as T) || first);
  return [v, (n) => (save(key, n), set(n))];
}

/** One folder's files. The old list stays (dimmed) until the new one is here. */
export function useFolder(place: Place) {
  const [shown, setShown] = useState<Shown | null>(null);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const turn = useRef(0);
  const load = useCallback(
    async (more?: Shown) => {
      const mine = ++turn.current;
      setBusy(true);
      setError("");
      try {
        if (place.kind !== "s3") {
          const r = await read<Listed>("files.list", { kind: place.kind, cid: place.cid, path: place.prefix });
          if (mine !== turn.current) return;
          const items = r.entries.map((e) => {
            const dir = e.kind === "dir";
            return { id: `${place.prefix}${e.name}${dir ? "/" : ""}`, name: e.name, dir, size: e.size, modified: e.modified * 1000, mode: e.mode, owner: e.owner, link: e.link, dead: !dir && e.kind !== "file" };
          });
          setShown({ prefix: place.prefix, items, next: "", conn: r.label, versioned: false });
          return;
        }
        let items: Item[] = more?.items ?? [];
        let token = more?.next ?? "";
        for (let page = 0; page < PAGES_AT_ONCE; page++) {
          const r = await read<Reply>("s3.bucket", { cid: place.cid, bucket: place.bucket, prefix: place.prefix, tab: "files", token });
          if (mine !== turn.current) return;
          if (r.error || !r.listing) throw new Error(r.error || "The store sent no file list.");
          const cut = place.prefix.length;
          items = [
            ...items,
            ...r.listing.folders.map((f) => ({ id: f, name: nameOf(f.slice(cut)), dir: true, size: 0, modified: 0 })),
            ...r.listing.objects.filter((o) => o.key !== place.prefix).map((o) => ({ id: o.key, name: o.key.slice(cut), dir: false, size: o.size, modified: ms(o.modified) })),
          ];
          token = r.listing.next;
          setShown({ prefix: place.prefix, items, next: token, conn: r.conn.name, versioned: r.versioning === "Enabled" });
          if (!token) break;
        }
      } catch (e) {
        if (mine !== turn.current) return;
        setError(errMessage(e));
        setShown((s) => (s?.prefix === place.prefix ? s : null)); // another folder's files never stand under this one's name
      } finally {
        if (mine === turn.current) setBusy(false);
      }
    },
    [place.kind, place.cid, place.bucket, place.prefix],
  );
  useEffect(() => void load(), [load]);
  return { shown, busy, error, load };
}

export function NameBox({ value, onDone }: { value: string; onDone: (name: string) => void }) {
  const ref = useRef<HTMLInputElement>(null);
  const over = useRef(false);
  useLayoutEffect(() => {
    const el = ref.current!;
    el.focus();
    const dot = value.lastIndexOf(".");
    el.setSelectionRange(0, dot > 0 ? dot : value.length);
  }, []);
  const end = (name: string) => {
    if (over.current) return;
    over.current = true;
    onDone(name);
  };
  return (
    <input
      ref={ref}
      class="fm-name"
      aria-label="Name"
      defaultValue={value}
      spellcheck={false}
      onClick={(e) => e.stopPropagation()}
      onDblClick={(e) => e.stopPropagation()}
      onPointerDown={(e) => e.stopPropagation()}
      onKeyDown={(e) => {
        e.stopPropagation();
        if (e.key === "Enter") end(e.currentTarget.value.trim());
        if (e.key === "Escape") end("");
      }}
      onBlur={(e) => end(e.currentTarget.value.trim())}
    />
  );
}

/** `root` is the top folder ("" or, for SFTP, an absolute path); `home` is one level above it. */
