// One folder at a time: where you are, what you can do with it, and dropping files on it.
import { ArrowUp, ChevronRight, Download, Folder, FolderOpen, FolderPlus, Pencil, RotateCw, Trash2, Upload } from "lucide-preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { type Item, useFolder } from "../../src/views/files/browser-core";
import { dropped, nameOf, parentOf, type Up, uploadInto, useChanged } from "../../src/views/files/ops";
import { download, erase, newFolder, rename } from "./actions";
import { PaneHead } from "./head";
import { List } from "./list";
import type { Source } from "./source";
import "./files.css";

function crumbs(root: string, prefix: string): { label: string; path: string }[] {
  const out: { label: string; path: string }[] = [];
  for (let p = prefix; p !== root && p; p = parentOf(p)) out.unshift({ label: nameOf(p), path: p });
  return out;
}

const byName = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

export function Browser({ source, name, onClose }: { source: Source; name: string; onClose: () => void }) {
  const { spot, root } = source;
  const [prefix, setPrefix] = useState(root);
  const { shown, busy, error, load } = useFolder({ ...spot, prefix });
  const [note, setNote] = useState("");
  const [over, setOver] = useState(false);
  const [picked, setPicked] = useState<Item[]>([]);
  const [want, setWant] = useState(""); // the item to put the cursor on in the next list
  const pick = useRef<HTMLInputElement>(null);
  useChanged(() => void load());

  const listing = shown?.prefix === prefix ? shown : null;
  const items = useMemo(
    () => [...(listing?.items ?? [])].sort((a, b) => Number(b.dir) - Number(a.dir) || byName.compare(a.name, b.name)),
    [listing],
  );
  // Only what is still in the list counts: the rest was deleted or renamed.
  const chosen = useMemo(() => {
    const ids = new Set(picked.map((i) => i.id));
    return items.filter((i) => ids.has(i.id));
  }, [items, picked]);
  const drives = spot.kind === "app" && !prefix; // the list of drives: nothing can be changed there
  const ready = !!listing && !drives;
  const top = spot.kind === "app" ? "Drives" : root === "/" ? "/" : nameOf(root);
  const where = prefix || "drives";

  const go = (p: string, from = "") => {
    setNote("");
    setPicked([]);
    setWant(from);
    setPrefix(p);
  };
  const up = () => prefix !== root && go(parentOf(prefix), prefix);
  const run = async (what: Promise<string | void>) => {
    setNote("");
    const said = await what;
    if (said) setNote(said);
  };
  function open(i: Item) {
    if (i.dir) go(i.id);
    else if (i.dead) setNote(`${i.name} is a link that can't be opened here.`);
    else download(spot, [i]);
  }
  const send = (ups: Up[]) => ready && void uploadInto({ ...spot, prefix }, ups);

  // A file dropped beside the pane must not replace the whole app with that file.
  useEffect(() => {
    const stop = (e: DragEvent) => e.dataTransfer?.types.includes("Files") && e.preventDefault();
    addEventListener("dragover", stop);
    addEventListener("drop", stop);
    return () => (removeEventListener("dragover", stop), removeEventListener("drop", stop));
  }, []);

  const tool = (label: string, Icon: typeof Folder, on: boolean, act: () => void, extra = "") => (
    <button type="button" class={`plain pp-tool${extra ? ` ${extra}` : ""}`} title={label} aria-label={label} disabled={!on} onClick={act}>
      <Icon size={16} aria-hidden="true" />
      <span class="pp-tool-label">{label}</span>
    </button>
  );

  return (
    <section
      class={`pp pp-files${over ? " pp-over" : ""}`}
      aria-label={`Files on ${name}`}
      onDragOver={(e) => {
        if (!e.dataTransfer?.types.includes("Files")) return;
        e.preventDefault();
        e.dataTransfer.dropEffect = ready ? "copy" : "none";
        setOver(ready);
      }}
      onDragLeave={(e) => !e.currentTarget.contains(e.relatedTarget as Node | null) && setOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setOver(false);
        if (ready && e.dataTransfer) void dropped(e.dataTransfer).then(send, () => setNote("Those files could not be read."));
      }}
    >
      <PaneHead icon={<Folder size={16} aria-hidden="true" />} name="Files" where={where} onClose={onClose} />
      <div class="pp-tools" role="toolbar" aria-label="File actions">
        {tool("Up one folder", ArrowUp, prefix !== root, up)}
        <nav aria-label="Folder path">
          <button type="button" onClick={() => go(root)}>{top}</button>
          {crumbs(root, prefix).map((c) => (
            <span key={c.path}>
              <ChevronRight size={13} aria-hidden="true" />
              <button type="button" aria-current={c.path === prefix ? "page" : undefined} onClick={() => go(c.path)}>{c.label}</button>
            </span>
          ))}
        </nav>
        {tool("Refresh", RotateCw, !busy, () => void load())}
        {tool("New folder", FolderPlus, ready, () => void run(newFolder(spot, prefix, setWant)))}
        {tool("Upload files", Upload, ready, () => pick.current?.click())}
        {tool("Download", Download, ready && chosen.length > 0, () => download(spot, chosen))}
        {tool("Rename", Pencil, ready && chosen.length === 1, () => void run(rename(spot, chosen[0], setWant)))}
        {tool("Delete", Trash2, ready && chosen.length > 0, () => void erase(spot, chosen))}
        {tool("Open", FolderOpen, ready && chosen.length === 1, () => chosen[0] && open(chosen[0]), "pp-touch-open")}
      </div>
      <input
        ref={pick}
        type="file"
        multiple
        hidden
        onChange={(e) => {
          send([...(e.currentTarget.files ?? [])].map((file) => ({ file, path: file.name })));
          e.currentTarget.value = "";
        }}
      />
      {note && <p class="pp-note bad" role="alert">{note}</p>}
      {chosen.length > 0 && (
        <p class="pp-chosen" role="status">{chosen.length === 1 ? chosen[0].name : `${chosen.length} items selected`}</p>
      )}
      {error ? (
        <div class="pp-say">
          <p class="bad" role="alert">{error}</p>
          <button type="button" onClick={() => void load()}>Try again</button>
          {prefix !== root && <button type="button" onClick={up}>Go up</button>}
        </div>
      ) : !listing ? (
        <div class="pp-say"><p role="status">Loading…</p></div>
      ) : !items.length ? (
        <div class="pp-say"><p>This folder is empty.</p></div>
      ) : (
        <List
          key={prefix}
          items={items}
          want={want}
          label={`Files in ${where}`}
          onPick={setPicked}
          onOpen={open}
          onUp={up}
          onRefresh={() => void load()}
          onRename={(i) => ready && void run(rename(spot, i, setWant))}
          onDelete={(list) => ready && void erase(spot, list)}
        />
      )}
      {ready && <p class="pp-drop">Drop files here to copy them to {name}</p>}
    </section>
  );
}
