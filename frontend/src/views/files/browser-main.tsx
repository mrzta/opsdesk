// File-browser page state and interaction handlers.
import {
  ArrowDownUp, ArrowLeft, ArrowRight, ArrowUp, Check, ChevronRight, ClipboardPaste, Copy, Download, Eye, FolderInput, FolderPlus, FolderUp, Info,
  FilePlus, KeyRound, LayoutGrid, Link2, List, MoreVertical, Pencil, Plus, RotateCw, Scissors, Search, Trash2, Upload, X,
} from "lucide-preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { read } from "../../api";
import { usePlus } from "../../plus";
import { bytes } from "../../format";
import { ask } from "../../modal";
import { navigate, useLocation } from "../../router";
import { errMessage, op } from "../network/common";
import { KindIcon, Preview, when } from "./explorer";
import { type MenuAt, type MenuItem, PopMenu } from "./menu";
import {
  changed, count, createFile, dragMoves, dropped, fileUrl, getDragged, hrefOf, nameOf, parentOf, paste, type Picked, type Place, remove, sameSpot,saveZip, setClip, setDragged, type Spot, type Up,
  uploadInto, useChanged, useClip,
} from "./ops";
import "./fm.css";
import { editable, focusAll, ms, NameBox, photo, readable, THUMB_MAX, typeOf, useFolder, useSaved, type Hit, type Item, type SortKey } from "./browser-core";
import { Editor, Facts, Mode, Share, Viewer } from "./browser-dialogs";

export function FileBrowser({ spot, title, root = "", home, tabs }: { spot: Spot; title: string; root?: string; home?: { href: string; label: string }; tabs?: preact.ComponentChildren }) {
  const { search } = useLocation();
  const { kind, cid, bucket } = spot;
  const asked = search.get(kind === "s3" ? "prefix" : "path") || "";
  const prefix = asked && kind !== "s3" ? `${asked.replace(/\/+$/, "")}/` : asked || root;
  const place: Place = { ...spot, prefix };
  const { shown, busy, error, load } = useFolder(place);
  const clip = useClip();
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [at, setAt] = useState(""); // the item the keyboard is on
  const anchor = useRef("");
  const [touchSel, setTouchSel] = useState(false);
  const [narrow, setNarrow] = useState(() => window.matchMedia("(max-width: 600px)").matches);
  const [naming, setNaming] = useState(""); // an item's id, "+" for a new folder, "+file" for a new file
  const [menu, setMenu] = useState<MenuAt | null>(null);
  const [note, setNote] = useState("");
  const [query, setQuery] = useState("");
  const [hits, setHits] = useState<{ q: string; items: Item[]; partial: boolean } | null>(null);
  const [finding, setFinding] = useState(false);
  const seek = useRef(0); // an answer to a search that was closed or replaced is dropped
  const unfind = () => (seek.current++, setHits(null), setFinding(false));
  const [typing, setTyping] = useState(false);
  const [target, setTarget] = useState(""); // the folder a drag is over
  const [view, setView] = useSaved<"list" | "icons">("files.view", "list");
  const [pane, setPane] = useSaved<"on" | "off">("files.details", "on");
  const [sort, setSort] = useSaved<string>("files.sort", "name");
  const [sortKey, down] = [sort.replace("-", "") as SortKey, sort.startsWith("-")];
  const box = useRef<HTMLDivElement>(null);
  const band = useRef<HTMLDivElement>(null);
  const pickFiles = useRef<HTMLInputElement>(null);
  const pickFolder = useRef<HTMLInputElement>(null);
  const touch = useRef(false);
  const press = useRef<{ timer: number; x: number; y: number; fired: boolean }>({ timer: 0, x: 0, y: 0, fired: false });
  const ahead = useRef({ text: "", at: 0 });
  const want = useRef(""); // select this once the list has it

  const here = prefix !== root ? nameOf(prefix) : title;
  const clear = () => (setSel(new Set()), setTouchSel(false));
  useChanged(() => (void load(), hits && void find(hits.q))); // what a search found may have changed too
  useEffect(() => {
    clear();
    unfind();
    setQuery("");
    setNaming("");
    setNote("");
    setAt("");
  }, [kind, cid, bucket, prefix]);

  const listing = shown?.prefix === prefix ? shown : null;
  const items = useMemo(() => {
    const q = query.trim().toLowerCase();
    const all = hits ? hits.items : (shown?.items ?? []).filter((i) => !q || i.name.toLowerCase().includes(q));
    const by = (a: Item, b: Item) => a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" });
    return [...all].sort((a, b) => {
      if (a.dir !== b.dir) return a.dir ? -1 : 1;
      const d = sortKey === "size" ? a.size - b.size : sortKey === "modified" ? a.modified - b.modified : sortKey === "type" ? typeOf(a).localeCompare(typeOf(b)) : 0;
      return (d || by(a, b)) * (down ? -1 : 1);
    });
  }, [shown, hits, query, sort]);
  const picked = items.filter((i) => sel.has(i.id));
  const one = picked.length === 1 ? picked[0] : null;
  const from: Picked = { ...spot, items: picked.map((i) => i.id) };

  useEffect(() => {
    const m = window.matchMedia("(max-width: 600px)");
    const on = () => setNarrow(m.matches);
    m.addEventListener("change", on);
    return () => m.removeEventListener("change", on);
  }, []);

  // Drop what is gone from the selection, and pick up what was just made or renamed.
  useEffect(() => {
    if (want.current && items.some((i) => i.id === want.current)) {
      const id = want.current;
      want.current = "";
      setSel(new Set([id]));
      setAt(id);
      anchor.current = id;
      reveal(id);
    } else if (picked.length !== sel.size) setSel(new Set(from.items));
    if (!picked.length && touchSel) setTouchSel(false);
  }, [items]);

  const rowOf = (id: string) => [...(box.current?.querySelectorAll<HTMLElement>("[data-id]") ?? [])].find((r) => r.dataset.id === id);
  const reveal = (id: string) => requestAnimationFrame(() => rowOf(id)?.scrollIntoView({ block: "nearest" }));
  const goto = (p: string) => navigate(hrefOf(spot, p === root ? "" : p));
  const srcOf = (i: Item) => fileUrl(spot, i.id, "preview");

  function select(id: string, e: { ctrlKey?: boolean; metaKey?: boolean; shiftKey?: boolean }) {
    const add = e.ctrlKey || e.metaKey;
    if (e.shiftKey && anchor.current) {
      const a = items.findIndex((i) => i.id === anchor.current);
      const b = items.findIndex((i) => i.id === id);
      if (a >= 0 && b >= 0) {
        const range = items.slice(Math.min(a, b), Math.max(a, b) + 1).map((i) => i.id);
        setSel(new Set(add ? [...sel, ...range] : range));
      } else {
        anchor.current = id;
        setSel(new Set(add ? [...sel, id] : [id]));
      }
    } else {
      anchor.current = id;
      if (add) toggle(id);
      else setSel(new Set([id]));
    }
    setAt(id);
  }
  function toggle(id: string) {
    const n = new Set(sel);
    if (!n.delete(id)) n.add(id);
    setSel(n);
    anchor.current = id;
    if (!n.size) setTouchSel(false);
  }

  // ---- actions
  function open(i: Item) {
    if (i.dir) return goto(i.id);
    if (i.dead) return setNote(`${i.name} is a link to ${i.link || "something"} that can't be opened here.`);
    void ask(i.name, (close) => <Viewer items={items.filter((x) => !x.dir && !x.dead)} first={i} srcOf={srcOf} save={(x) => save([x])} edit={(x) => (close(), edit(x))} />, true);
  }
  const edit = (i: Item) => void ask(`Edit ${i.name}`, (close, setLocked) => <Editor spot={spot} item={i} close={() => close()} setLocked={setLocked} />, true);
  function save(what: Item[]) {
    if (!what.length) return;
    if (what.length === 1 && !what[0].dir) {
      const a = document.createElement("a");
      a.href = fileUrl(spot, what[0].id, "download");
      a.download = what[0].name;
      a.click();
      setNote("Your browser is saving the download.");
    } else void saveZip({ ...spot, items: what.map((i) => i.id) });
  }
  const cut = () => picked.length && setClip({ ...from, cut: true });
  const copy = () => picked.length && setClip({ ...from, cut: false });
  const pasteHere = (into = prefix) => clip && void paste(clip, { ...spot, prefix: into }, clip.cut);
  const rename = () => one && setNaming(one.id);
  const newFolder = () => (unfind(), setQuery(""), setNaming("+"));
  const newFile = () => (unfind(), setQuery(""), setNaming("+file"));
  async function del() {
    if (picked.length && (await remove(from, !!shown?.versioned))) clear();
  }
  async function named(id: string, name: string) {
    setNaming("");
    box.current?.focus({ preventScroll: true });
    const old = id.startsWith("+") ? "" : nameOf(id);
    if (!name || name === old) return;
    setNote("");
    try {
      if (id === "+file") {
        if (name.includes("/")) throw new Error("A name can't contain a slash.");
        await createFile(place, name);
        want.current = prefix + name;
      } else if (id === "+") want.current = (await op<{ item: string }>("files.mkdir", { ...spot, path: prefix, name })).item;
      else want.current = (await op<{ item: string }>("files.rename", { ...spot, item: id, name })).item;
      changed();
    } catch (e) {
      want.current = "";
      setNote(errMessage(e));
    }
  }
  function upload(files: FileList | null) {
    void uploadInto(place, [...(files ?? [])].map((file): Up => ({ file, path: file.webkitRelativePath || file.name })));
  }
  async function find(q = query.trim()) {
    if (q.length < 2) return;
    const mine = ++seek.current;
    setFinding(true);
    setNote("");
    try {
      const r = await read<{ hits: Hit[]; partial: boolean }>("files.search", { ...spot, path: prefix, query: q });
      if (mine !== seek.current) return;
      setHits({ q, partial: r.partial, items: r.hits.map((h) => ({ id: h.kind === "dir" ? `${h.path.replace(/\/$/, "")}/` : h.path, name: h.name, dir: h.kind === "dir", size: h.size, modified: ms(h.modified) })) });
      clear();
    } catch (e) {
      if (mine === seek.current) setNote(errMessage(e));
    } finally {
      if (mine === seek.current) setFinding(false);
    }
  }
  const share = (i: Item) => void ask(`Link to ${i.name}`, () => <Share cid={cid} bucket={bucket} item={i.id} />);
  const properties = (what: Item[]) => void ask(what.length === 1 ? what[0].name : count(what.length, "item"), () => <Facts spot={spot} title={title} items={what} />);
  const permissions = (i: Item) => void ask(`Permissions of ${i.name}`, (close) => <Mode cid={cid} item={i} close={() => close()} />);

  // ---- menus
  const icon = { size: 16, "aria-hidden": true as const };
  function itemMenu(x: number, y: number, what: Item[]): void {
    const single = what.length === 1 ? what[0] : null;
    const mine: Picked = { ...spot, items: what.map((i) => i.id) };
    const list: MenuItem[] = [
      single && { label: "Open", icon: <Eye {...icon} />, keys: "Enter", run: () => open(single) },
      { label: single && !single.dir ? "Download" : "Download as zip", icon: <Download {...icon} />, run: () => save(what) },
      ...(single && editable(single) ? [{ label: "Edit", icon: <Pencil {...icon} />, run: () => edit(single) }] : []),
      ...(single && !single.dir && kind === "s3" ? [{ label: "Get a link", icon: <Link2 {...icon} />, run: () => share(single) }] : []),
      ...(hits && single ? [{ label: "Open its folder", icon: <FolderInput {...icon} />, run: () => ((want.current = single.id), goto(parentOf(single.id))) }] : []),
      null,
      { label: "Cut", icon: <Scissors {...icon} />, keys: "Ctrl+X", run: () => setClip({ ...mine, cut: true }) },
      { label: "Copy", icon: <Copy {...icon} />, keys: "Ctrl+C", run: () => setClip({ ...mine, cut: false }) },
      ...(single?.dir && clip ? [{ label: "Paste into it", icon: <ClipboardPaste {...icon} />, run: () => pasteHere(single.id) }] : []),
      null,
      ...(single ? [{ label: "Rename", icon: <Pencil {...icon} />, keys: "F2", run: () => setNaming(single.id) }] : []),
      { label: "Delete", icon: <Trash2 {...icon} />, keys: "Del", danger: true, run: () => void remove(mine, !!shown?.versioned) },
      null,
      ...(single && kind === "sftp" ? [{ label: "Permissions", icon: <KeyRound {...icon} />, run: () => permissions(single) }] : []),
      { label: "Properties", icon: <Info {...icon} />, run: () => properties(what) },
    ];
    setMenu({ x, y, title: single ? single.name : count(what.length, "item"), items: single ? list : list.slice(1) });
  }
  const sorts: MenuItem[] = (["name", "modified", "type", "size"] as SortKey[]).map((k) => ({
    label: { name: "Name", modified: "Date modified", type: "Type", size: "Size" }[k], on: sortKey === k, run: () => setSort(k),
  }));
  const order: MenuItem[] = [null, { label: "Ascending", on: !down, run: () => setSort(sortKey) }, { label: "Descending", on: down, run: () => setSort(`-${sortKey}`) }];
  const uploadFolder = () => {
    // The Android app says so where Android can choose a folder (17 and newer); a phone's browser asks by itself.
    if ("opsdeskMore" in window && !("opsdeskFolders" in window)) {
      void ask<void>("Upload a folder", (close) => (
        <>
          <p>This Android version can't choose a whole folder here. Use <strong>Upload files</strong> and select the files instead.</p>
          <div class="btn-row dk-actions">
            <button type="button" class="btn" onClick={() => close()}>OK</button>
          </div>
        </>
      ));
      return;
    }
    pickFolder.current?.click();
  };
  const makes: MenuItem[] = [
    { label: "New folder", icon: <FolderPlus {...icon} />, run: newFolder },
    { label: "New text file", icon: <FilePlus {...icon} />, run: newFile },
    { label: "Upload files", icon: <Upload {...icon} />, run: () => pickFiles.current?.click() },
    { label: "Upload a folder", icon: <FolderUp {...icon} />, run: uploadFolder },
  ];
  usePlus(() => makes);
  const under = (e: MouseEvent, menuItems: MenuItem[], title: string) => {
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    setMenu({ x: r.left, y: r.bottom + 4, title, items: menuItems });
  };
  function spaceMenu(x: number, y: number) {
    setMenu({
      x, y, title: here,
      items: [
        { label: "Paste", icon: <ClipboardPaste {...icon} />, keys: "Ctrl+V", off: !clip, run: () => pasteHere() },
        null, ...makes, null,
        { label: "Select all", keys: "Ctrl+A", off: !items.length, run: () => setSel(new Set(items.map((i) => i.id))) },
        { label: "Refresh", icon: <RotateCw {...icon} />, run: () => void load() },
        { label: view === "list" ? "Large icons" : "Details", icon: <LayoutGrid {...icon} />, run: () => setView(view === "list" ? "icons" : "list") },
      ],
    });
  }

  // ---- keyboard
  function keys(e: KeyboardEvent) {
    if ((e.target as HTMLElement).closest("input, button, a")) return;
    const ctrl = e.ctrlKey || e.metaKey;
    const i = items.findIndex((x) => x.id === at);
    const k = e.key;
    const move = (n: number) => {
      const to = items[Math.max(0, Math.min(items.length - 1, n))];
      if (!to) return;
      if (ctrl && !e.shiftKey) setAt(to.id);
      else select(to.id, { shiftKey: e.shiftKey });
      reveal(to.id);
    };
    let across = 1;
    if (view === "icons") {
      const rows = [...(box.current?.querySelectorAll<HTMLElement>("[data-id]") ?? [])];
      across = Math.max(1, rows.findIndex((r) => r.offsetTop > rows[0].offsetTop));
    }
    if (ctrl && k.toLowerCase() === "a") setSel(new Set(items.map((x) => x.id)));
    else if (ctrl && k.toLowerCase() === "c") copy();
    else if (ctrl && k.toLowerCase() === "x") cut();
    else if (ctrl && k.toLowerCase() === "v" && clip) pasteHere();
    else if (k === "ArrowDown") move(i < 0 ? 0 : i + across);
    else if (k === "ArrowUp") move(i < 0 ? 0 : i - across >= 0 ? i - across : i);
    else if (k === "ArrowRight" && view === "icons") move(i + 1);
    else if (k === "ArrowLeft" && view === "icons") move(i - 1);
    else if (k === "Home") move(0);
    else if (k === "End") move(items.length - 1);
    else if (k === "PageDown") move(i + 10);
    else if (k === "PageUp") move(i - 10);
    else if (k === "Enter" && (one || items[i])) open(one ?? items[i]);
    else if (k === " " && items[i]) toggle(items[i].id);
    else if (k === "F2") rename();
    else if (k === "F4") setTyping(true);
    else if (k === "Delete") void del();
    else if (k === "Backspace") history.back();
    else if (k === "Escape") clip?.cut ? setClip(null) : clear();
    else if ((k === "ContextMenu" || (k === "F10" && e.shiftKey)) && picked.length) {
      const r = rowOf(at || picked[0].id)?.getBoundingClientRect();
      itemMenu((r?.left ?? 0) + 40, r?.bottom ?? 0, picked);
    } else if (k.length === 1 && !ctrl && !e.altKey) {
      // Typing jumps to the name, as in Windows; the same letter again goes to the next one.
      const now = Date.now();
      const text = now - ahead.current.at < 900 ? ahead.current.text + k.toLowerCase() : k.toLowerCase();
      ahead.current = { text, at: now };
      const again = [...text].every((c) => c === text[0]);
      const seek = again ? text[0] : text;
      const start = again ? i + 1 : Math.max(0, i);
      const hit = [...items.slice(start), ...items.slice(0, start)].find((x) => x.name.toLowerCase().startsWith(seek));
      if (hit) select(hit.id, {}), reveal(hit.id);
    } else return;
    e.preventDefault();
  }
  // Files copied on the computer (or a screenshot) can be pasted straight in.
  useEffect(() => {
    const on = (e: ClipboardEvent) => {
      if ((e.target as Element | null)?.closest?.("input, textarea, dialog") || box.current?.closest("[hidden]")) return;
      const files = e.clipboardData?.files;
      if (files?.length) e.preventDefault(), upload(files);
    };
    document.addEventListener("paste", on);
    return () => document.removeEventListener("paste", on);
  }, [kind, cid, bucket, prefix]);

  // ---- touch: a long press starts selecting
  function pointerDown(e: PointerEvent, id: string) {
    touch.current = e.pointerType !== "mouse";
    clearTimeout(press.current.timer);
    press.current = { timer: 0, x: e.clientX, y: e.clientY, fired: false };
    if (!touch.current) return;
    press.current.timer = window.setTimeout(() => {
      press.current.fired = true;
      navigator.vibrate?.(15);
      setTouchSel(true);
      anchor.current = id;
      setSel(new Set([...sel, id]));
    }, 450);
  }
  function pointerMove(e: PointerEvent) {
    if (Math.hypot(e.clientX - press.current.x, e.clientY - press.current.y) > 10) clearTimeout(press.current.timer);
  }
  const pointerUp = () => clearTimeout(press.current.timer);
  function click(e: MouseEvent, i: Item) {
    if (press.current.fired) return void (press.current.fired = false);
    if (touch.current) return touchSel ? toggle(i.id) : open(i);
    select(i.id, e);
  }

  const stopBand = useRef<(() => void) | null>(null);
  useEffect(() => () => {
    clearTimeout(press.current.timer);
    stopBand.current?.();
  }, []);

  // ---- a box drawn with the mouse over empty space selects what it touches
  function startBand(e: PointerEvent) {
    if (e.pointerType !== "mouse" || e.button !== 0 || (e.target as Element).closest("[data-id], button, input, a")) return;
    const el = box.current!;
    const r = el.getBoundingClientRect();
    if (e.clientX > r.left + el.clientWidth) return; // the scrollbar
    stopBand.current?.();
    const keep = e.ctrlKey ? [...sel] : [];
    if (!e.ctrlKey) clear();
    const x0 = e.clientX - r.left + el.scrollLeft;
    const y0 = e.clientY - r.top + el.scrollTop;
    let raf = 0;
    let lastEvent: PointerEvent | null = null;
    const measure = () => {
      raf = 0;
      const m = lastEvent;
      if (!m || !band.current) return;
      const cur = el.getBoundingClientRect(); // the page may have scrolled meanwhile
      const x1 = m.clientX - cur.left + el.scrollLeft;
      const y1 = Math.min(m.clientY - cur.top + el.scrollTop, el.scrollHeight);
      const [l, t, w, h] = [Math.min(x0, x1), Math.min(y0, y1), Math.abs(x1 - x0), Math.abs(y1 - y0)];
      if (w + h < 6) return;
      Object.assign(band.current.style, { display: "block", left: `${l}px`, top: `${t}px`, width: `${w}px`, height: `${h}px` });
      const b = band.current.getBoundingClientRect();
      const inside = [...el.querySelectorAll<HTMLElement>("[data-id]")].filter((n) => {
        const q = n.getBoundingClientRect();
        return q.left < b.right && q.right > b.left && q.top < b.bottom && q.bottom > b.top;
      });
      setSel(new Set([...keep, ...inside.map((n) => n.dataset.id!)]));
    };
    const move = (m: PointerEvent) => {
      lastEvent = m;
      if (!raf) raf = requestAnimationFrame(measure);
    };
    const up = () => {
      if (raf) cancelAnimationFrame(raf);
      if (band.current) band.current.style.display = "none";
      removeEventListener("pointermove", move);
      removeEventListener("pointerup", up);
      removeEventListener("pointercancel", up);
      stopBand.current = null;
    };
    stopBand.current = up;
    addEventListener("pointermove", move);
    addEventListener("pointerup", up);
    addEventListener("pointercancel", up);
  }

  // ---- drag and drop
  function dragStart(e: DragEvent, i: Item) {
    const what = sel.has(i.id) ? picked : [i];
    if (!sel.has(i.id)) select(i.id, {});
    setDragged({ ...spot, items: what.map((x) => x.id) });
    e.dataTransfer!.effectAllowed = "copyMove";
    e.dataTransfer!.setData("text/plain", what.map((x) => x.name).join("\n"));
    // Chrome and Edge save the file when it is dropped on the desktop.
    if (what.length === 1 && !i.dir) e.dataTransfer!.setData("DownloadURL", `application/octet-stream:${i.name}:${location.origin}${fileUrl(spot, i.id, "download")}`);
  }
  /** Handlers for a place things can be dropped on: a folder, a step of the address, the list. */
  const dropOn = (to: string) => ({
    onDragOver: (e: DragEvent) => {
      const d = getDragged();
      if (d && sameSpot(d, spot) && d.items.some((i) => i.endsWith("/") && to.startsWith(i))) return; // not into itself
      if (!d && !e.dataTransfer?.types.includes("Files")) return;
      e.preventDefault();
      e.stopPropagation();
      e.dataTransfer!.dropEffect = d && dragMoves(e, { ...spot, prefix: to }) ? "move" : "copy";
      const mark = d && to === prefix ? "" : `/${to}`;
      if (target !== mark) setTarget(mark);
    },
    onDragLeave: (e: DragEvent) => !(e.currentTarget as Element).contains(e.relatedTarget as Node) && setTarget(""),
    onDrop: (e: DragEvent) => {
      const d = getDragged();
      e.preventDefault();
      e.stopPropagation();
      setTarget("");
      const dest = { ...spot, prefix: to };
      if (d) {
        const moving = dragMoves(e, dest);
        setDragged(null);
        if (moving || to !== prefix || e.ctrlKey) void paste(d, dest, moving);
      } else if (e.dataTransfer) void dropped(e.dataTransfer).then((ups) => uploadInto(dest, ups));
    },
  });

  const steps = prefix.slice(root.length).split("/").filter(Boolean);
  const typed = kind === "s3" ? `${bucket}/${prefix}` : prefix;
  const up = prefix !== root ? parentOf(prefix) : null;
  const waiting = busy && !listing;
  const heads: [SortKey, string][] = [["name", "Name"], ["modified", "Date modified"], ["type", "Type"], ["size", "Size"]];
  const cutting = clip?.cut && sameSpot(clip, spot) ? new Set(clip.items) : null;
  const folderCount = items.filter((i) => i.dir).length;
  const fileCount = items.filter((i) => !i.dir).length;
  const listedBytes = items.reduce((n, i) => n + i.size, 0);
  const coarse = typeof matchMedia === "function" && matchMedia("(pointer: coarse)").matches;

  return (
    <section class={`fm${touchSel ? " picking" : ""}`} aria-label={`Files in ${title}`}>
      <header class="fm-top">
        <div class="fm-title">
          <div class="fm-nav-icons" role="toolbar" aria-label="Folder navigation">
            <button type="button" aria-label="Back" title="Back" onClick={() => history.back()}><ArrowLeft {...icon} /></button>
            <button type="button" aria-label="Forward" title="Forward" onClick={() => history.forward()}><ArrowRight {...icon} /></button>
            <button type="button" aria-label="Up one folder" title="Up one folder" disabled={up == null && !home} onClick={() => (up != null ? goto(up) : home && navigate(home.href))}><ArrowUp {...icon} /></button>
            <button type="button" aria-label="Refresh" title="Refresh" onClick={() => void load()}><RotateCw {...icon} class={busy ? "turning" : ""} /></button>
            {narrow && <button type="button" class="fm-goto" aria-label="Type a folder address" title="Go to folder" onClick={() => setTyping(true)}><FolderInput {...icon} /></button>}
          </div>
          {typing ? (
            <form
              class="fm-address-edit"
              onSubmit={(e) => {
                e.preventDefault();
                const text = (e.currentTarget.elements[0] as HTMLInputElement).value.trim().replace(kind === "sftp" ? /^\/*/ : /^\/+/, kind === "sftp" ? "/" : "").replace(/\/+$/, "");
                const inside = kind !== "s3" ? text : text === bucket ? "" : text.startsWith(`${bucket}/`) ? text.slice(bucket.length + 1) : text;
                setTyping(false);
                goto(inside && `${inside}/`);
              }}
            >
              <input aria-label="Folder address" defaultValue={typed} spellcheck={false} ref={focusAll} onBlur={() => setTyping(false)} onKeyDown={(e) => e.key === "Escape" && setTyping(false)} />
            </form>
          ) : (
            <h1 class="fm-address" title="Click the empty part or press F4 to type an address" onClick={(e) => e.target === e.currentTarget && setTyping(true)}>
              {home && <a class="store" href={home.href}>{(kind === "s3" && shown?.conn) || home.label}</a>}
              {[root, ...steps.map((_, i) => `${root}${steps.slice(0, i + 1).join("/")}/`)].map((p, n) => (
                <span key={p}>
                  {(n > 0 || home) && <ChevronRight size={16} aria-hidden="true" />}
                  <a href={hrefOf(spot, p === root ? "" : p)} aria-current={p === prefix ? "location" : undefined} class={target === `/${p}` && p !== prefix ? "drop" : ""} {...dropOn(p)}>{p !== root ? nameOf(p) : title}</a>
                </span>
              ))}
            </h1>
          )}
        </div>
        <div class="fm-tools" role="toolbar" aria-label="File view">
          <form class="fm-find" role="search" onSubmit={(e) => (e.preventDefault(), void find())}>
            <Search {...icon} />
            <input
              type="search"
              aria-label="Filter this folder, or press Enter to search the folders below too"
              placeholder={`Search ${here}`}
              value={query}
              onInput={(e) => (setQuery(e.currentTarget.value), unfind())}
              onKeyDown={(e) => e.key === "Escape" && (setQuery(""), unfind())}
            />
          </form>
          <button type="button" class="fm-tool" onClick={(e) => under(e, [...sorts, ...order], "Sort by")} title="Sort"><ArrowDownUp {...icon} /><span>Sort</span></button>
          <button type="button" class="fm-tool" onClick={() => setView(view === "list" ? "icons" : "list")} title={view === "list" ? "Large icons" : "List"}>{view === "list" ? <LayoutGrid {...icon} /> : <List {...icon} />}<span>{view === "list" ? "Icons" : "List"}</span></button>
          <button type="button" class="fm-tool" aria-pressed={pane === "on"} onClick={() => setPane(pane === "on" ? "off" : "on")} title="Details pane"><Info {...icon} /><span>Details</span></button>
          <button type="button" class="fm-tool fm-new" onClick={(e) => under(e, makes, "New")}><Plus {...icon} /><span>New</span></button>
        </div>
        {tabs && <div class="fm-tabs">{tabs}</div>}
      </header>
      <div class="fm-frame">
        {(waiting || finding) && <div class="fm-line" role="progressbar" aria-label={finding ? "Searching" : "Opening the folder"} />}
        {picked.length > 0 ? (
          <div class="fm-summary fm-selection" role="toolbar" aria-label="Selected files">
            <strong>{picked.length} selected{picked.some((i) => !i.dir) ? ` · ${bytes(picked.reduce((n, i) => n + i.size, 0))}` : ""}</strong>
            <div class="fm-selection-actions">
              <button type="button" disabled={!one} onClick={() => one && open(one)}><Eye {...icon} /><span>Open</span></button>
              <button type="button" disabled={!picked.length} onClick={() => save(picked)}><Download {...icon} /><span>Download</span></button>
              <button type="button" onClick={cut}><Scissors {...icon} /><span>Cut</span></button>
              <button type="button" onClick={copy}><Copy {...icon} /><span>Copy</span></button>
              <button type="button" disabled={!one} onClick={rename}><Pencil {...icon} /><span>Rename</span></button>
              <button type="button" class="danger" onClick={() => void del()}><Trash2 {...icon} /><span>Delete</span></button>
              <button type="button" onClick={clear}><X {...icon} /><span>Clear</span></button>
            </div>
          </div>
        ) : (
          clip ? (
            <div class="fm-summary fm-clipboard" role="status">
              <span>{count(clip.items.length, "item")} ready to paste</span>
              <button type="button" onClick={() => pasteHere()}><ClipboardPaste {...icon} />Paste here</button>
              <button type="button" onClick={() => setClip(null)}><X {...icon} />Cancel</button>
            </div>
          ) : (
            <div class="fm-summary fm-count" role="status">
              <span>{!shown ? (error ? "" : "Opening the folder") : <>{count(folderCount, "folder")}, {count(fileCount, "file")}{listing?.next ? " so far" : ""}, {bytes(listedBytes)}</>}</span>
            </div>
          )
        )}
        {picked.length > 0 && clip && (
          <div class="fm-summary fm-clipboard" role="status">
            <span>{count(clip.items.length, "item")} ready to paste</span>
            <button type="button" onClick={() => pasteHere()}><ClipboardPaste {...icon} />Paste here</button>
            <button type="button" onClick={() => setClip(null)}><X {...icon} />Cancel</button>
          </div>
        )}
        {error && (
          <p class="fm-note bad" role="alert"><span>{error}</span> <button type="button" onClick={() => void load()}>Try again</button></p>
        )}
        {note && <p class="fm-note" role="status"><span>{note}</span> <button type="button" onClick={() => setNote("")}>OK</button></p>}
        {hits ? (
          <p class="fm-note" role="status">
            <span>{count(hits.items.length, "file")} named like “{hits.q}” in {here} and below{hits.partial ? ". There may be more: search a smaller folder" : ""}</span>
            <button type="button" onClick={() => (unfind(), setQuery(""))}>Close search</button>
          </p>
        ) : query.trim().length > 1 && (
          <p class="fm-note"><span>Showing matches in this folder only.</span> <button type="button" onClick={() => void find()}>Search the folders below too</button></p>
        )}
        <div class={`fm-body${pane === "on" && one ? " pane" : ""}`}>
          <div
            class={`fm-list ${view}${waiting ? " old" : ""}${target === `/${prefix}` ? " drop" : ""}`}
            ref={box}
            role="grid"
            aria-label="Files"
            aria-multiselectable="true"
            aria-busy={busy}
            tabIndex={0}
            onKeyDown={keys}
            onPointerDown={startBand}
            onContextMenu={(e) => {
              e.preventDefault();
              if (!touch.current && !(e.target as Element).closest("[data-id]")) clear(), spaceMenu(e.clientX, e.clientY);
            }}
            {...dropOn(prefix)}
          >
            <div class="fm-head" role="row">
              {heads.map(([k, text]) => (
                <span key={k} role="columnheader" class={k} aria-sort={sortKey === k ? (down ? "descending" : "ascending") : "none"}>
                  <button type="button" onClick={() => setSort(sortKey === k && !down ? `-${k}` : k)}>
                    {text}{sortKey === k && <span aria-hidden="true">{down ? " ↓" : " ↑"}</span>}
                  </button>
                </span>
              ))}
              <span />
            </div>
            {naming.startsWith("+") && (
              <div class="fm-row on" role="row">
                <span class="name"><KindIcon item={{ kind: naming === "+" ? "dir" : "file", name: "" }} size={view === "icons" ? 44 : 20} /><NameBox key={naming} value={naming === "+" ? "New folder" : "New file.txt"} onDone={(n) => void named(naming, n)} /></span>
              </div>
            )}
            {items.map((i) => (
              <div
                key={i.id}
                data-id={i.id}
                role="row"
                aria-selected={sel.has(i.id)}
                class={`fm-row${sel.has(i.id) ? " on" : ""}${at === i.id ? " at" : ""}${cutting?.has(i.id) ? " cut" : ""}${target === `/${i.id}` ? " drop" : ""}`}
                draggable={naming !== i.id && !coarse}
                onDragStart={(e) => dragStart(e, i)}
                onDragEnd={() => (setDragged(null), setTarget(""))}
                onPointerDown={(e) => pointerDown(e, i.id)}
                onPointerMove={pointerMove}
                onPointerUp={pointerUp}
                onPointerCancel={pointerUp}
                onClick={(e) => click(e, i)}
                onDblClick={() => !touch.current && open(i)}
                onContextMenu={(e) => {
                  e.preventDefault();
                  if (touch.current) return;
                  if (!sel.has(i.id)) select(i.id, {});
                  itemMenu(e.clientX, e.clientY, sel.has(i.id) ? picked : [i]);
                }}
                {...(i.dir ? dropOn(i.id) : {})}
              >
                <span class="name" role="gridcell">
                  <input type="checkbox" tabIndex={-1} aria-label={`Select ${i.name}`} checked={sel.has(i.id)} onClick={(e) => (e.stopPropagation(), toggle(i.id))} />
                  {view === "icons" && photo(i.name) && i.size <= THUMB_MAX ? <img src={srcOf(i)} alt="" loading="lazy" draggable={false} /> : <KindIcon item={{ kind: i.dir ? "dir" : i.dead ? "link" : "file", name: i.name }} size={view === "icons" ? 44 : 20} />}
                  {naming === i.id ? <NameBox value={i.name} onDone={(n) => void named(i.id, n)} /> : (
                    <span class="nm" title={i.name}>
                      {i.name}
                      {hits && <small>{parentOf(i.id) || title}</small>}
                      <small class="ph">{i.dir || i.dead ? typeOf(i) : `${bytes(i.size)} · ${when(i.modified)}`}</small>
                    </span>
                  )}
                </span>
                <span class="modified" role="gridcell">{when(i.modified)}</span>
                <span class="type" role="gridcell">{typeOf(i)}</span>
                <span class="size" role="gridcell">{i.dir ? "" : bytes(i.size)}</span>
                <button
                  type="button"
                  class="more"
                  aria-label={`Actions for ${i.name}`}
                  onPointerDown={(e) => e.stopPropagation()}
                  onClick={(e) => {
                    e.stopPropagation();
                    const r = e.currentTarget.getBoundingClientRect();
                    if (!sel.has(i.id) && !touch.current) setSel(new Set([i.id]));
                    itemMenu(r.right - 220, r.bottom + 4, sel.has(i.id) ? picked : [i]);
                  }}
                ><MoreVertical size={18} aria-hidden="true" /></button>
              </div>
            ))}
            {!items.length && !busy && !error && !naming.startsWith("+") && (
              <div class="fm-empty">
                {hits ? (
                  <p>Nothing was found.</p>
                ) : query ? (
                  <p>Nothing in this folder matches.</p>
                ) : (
                  <>
                    <strong>Nothing here yet</strong>
                    <p>Drop files here or press New</p>
                    <button type="button" class="fm-empty-upload" onClick={() => pickFiles.current?.click()}><Upload {...icon} /> Upload files</button>
                  </>
                )}
              </div>
            )}
            {!hits && listing?.next && !busy && (
              <div class="fm-empty"><button type="button" class="xbtn" onClick={() => void load(listing)}>Show more files (first {shown!.items.length} shown)</button></div>
            )}
            {target === `/${prefix}` && <div class="fm-drop-label" aria-hidden="true">Drop to upload here</div>}
            <div class="fm-band" ref={band} />
          </div>
          {pane === "on" && one && (
            <aside class="fm-pane" aria-label="Details">
              <h2>{one.name}</h2>
              {!one.dir && readable(one.name) && one.size <= THUMB_MAX && <Preview url={srcOf(one)} name={one.name} />}
              <Facts spot={spot} title={title} items={[one]} />
            </aside>
          )}
        </div>
      </div>
      {touchSel && (
        <div class="fm-act" role="toolbar" aria-label="Selected files">
          <button type="button" aria-label="Stop selecting" onClick={clear}><X size={20} aria-hidden="true" /><span>{picked.length}</span></button>
          <button type="button" onClick={() => (cut(), clear())}><Scissors size={20} aria-hidden="true" /><span>Cut</span></button>
          <button type="button" onClick={() => (copy(), clear())}><Copy size={20} aria-hidden="true" /><span>Copy</span></button>
          <button type="button" onClick={() => void del()}><Trash2 size={20} aria-hidden="true" /><span>Delete</span></button>
          <button type="button" aria-label="Select all" onClick={() => setSel(new Set(items.map((i) => i.id)))}><Check size={20} aria-hidden="true" /><span>All</span></button>
          <button type="button" onClick={() => itemMenu(0, 0, picked)}><MoreVertical size={20} aria-hidden="true" /><span>More</span></button>
        </div>
      )}
      <input ref={pickFiles} type="file" multiple hidden onChange={(e) => (upload(e.currentTarget.files), (e.currentTarget.value = ""))} />
      <input ref={(el) => { pickFolder.current = el; el?.setAttribute("webkitdirectory", ""); }} type="file" multiple hidden onChange={(e) => (upload(e.currentTarget.files), (e.currentTarget.value = ""))} />
      {menu && <PopMenu at={menu} onClose={() => (setMenu(null), box.current?.focus({ preventScroll: true }))} />}
    </section>
  );
}

