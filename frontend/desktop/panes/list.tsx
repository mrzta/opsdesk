// The files of one folder. Only the rows in sight are in the page, so thousands stay quick.
import { File as FileIcon, Folder, HardDrive } from "lucide-preact";
import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { bytes } from "../../src/format";
import type { Item } from "../../src/views/files/browser-core";

const ROW = 34; // px, as .pp-row
const PHONE_ROW = 64; // px, as the phone rules in screens/machine/phone.css set it
const PHONE = "(max-width: 600px), (hover: none) and (pointer: coarse) and (max-height: 600px)";
const SPARE = 8;
let lists = 0;

function day(ms: number): string {
  if (!ms) return "";
  const d = new Date(ms);
  const now = new Date();
  const days = Math.round((new Date(now.toDateString()).getTime() - new Date(d.toDateString()).getTime()) / 86_400_000);
  if (days === 0) return "today";
  if (days === 1) return "yesterday";
  return d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: d.getFullYear() === now.getFullYear() ? undefined : "numeric" });
}

type Props = {
  items: Item[];
  want: string;
  label: string;
  onPick: (items: Item[]) => void;
  onOpen: (i: Item) => void;
  onUp: () => void;
  onRefresh: () => void;
  onRename: (i: Item) => void;
  onDelete: (items: Item[]) => void;
};

export function List({ items, want, label, onPick, onOpen, onUp, onRefresh, onRename, onDelete }: Props) {
  const box = useRef<HTMLDivElement>(null);
  const before = useRef<HTMLDivElement>(null);
  const after = useRef<HTMLDivElement>(null);
  const [uid] = useState(() => `pp-list${++lists}`);
  const [view, setView] = useState({ top: 0, height: 400 });
  const [row, setRow] = useState(() => (typeof matchMedia === "function" && matchMedia(PHONE).matches ? PHONE_ROW : ROW));
  const [at, setAt] = useState(0);
  const [sel, setSel] = useState<Set<string>>(new Set());
  const anchor = useRef(0);
  const wanted = useRef("");

  useEffect(() => {
    const mq = matchMedia(PHONE);
    const on = () => setRow(mq.matches ? PHONE_ROW : ROW);
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, []);

  const cursor = Math.min(at, items.length - 1);
  const first = Math.max(0, Math.min(items.length - 1, Math.floor(view.top / row)) - SPARE);
  const last = Math.min(items.length, Math.ceil((view.top + view.height) / row) + SPARE);

  const choose = (next: Set<string>) => {
    setSel(next);
    onPick(items.filter((i) => next.has(i.id)));
  };
  function reveal(n: number) {
    const el = box.current!;
    if (n * row < el.scrollTop) el.scrollTop = n * row;
    else if ((n + 1) * row > el.scrollTop + el.clientHeight) el.scrollTop = (n + 1) * row - el.clientHeight;
  }
  function move(to: number, e: { shiftKey: boolean }) {
    const n = Math.max(0, Math.min(items.length - 1, to));
    setAt(n);
    reveal(n);
    if (e.shiftKey) {
      const [a, b] = [anchor.current, n].sort((x, y) => x - y);
      choose(new Set(items.slice(a, b + 1).map((i) => i.id)));
    } else {
      anchor.current = n;
      choose(new Set([items[n].id]));
    }
  }
  function toggle(n: number) {
    const next = new Set(sel);
    if (!next.delete(items[n].id)) next.add(items[n].id);
    anchor.current = n;
    setAt(n);
    choose(next);
  }

  useLayoutEffect(() => {
    const el = box.current!;
    const measure = () => setView({ top: el.scrollTop, height: el.clientHeight });
    const watch = new ResizeObserver(measure);
    watch.observe(el);
    // Changing folders by keyboard removes the focused list: the new one takes the focus back.
    if (!document.activeElement || document.activeElement === document.body) el.focus({ preventScroll: true });
    return () => watch.disconnect();
  }, []);
  // The spacers stand for the rows left out. Set through the DOM: no inline styles in the markup.
  useLayoutEffect(() => {
    before.current!.style.height = `${first * row}px`;
    after.current!.style.height = `${(items.length - last) * row}px`;
  }, [first, last, items.length, row]);
  // A new list: keep what is still there, and go to what was just made or left.
  useEffect(() => {
    const n = items.findIndex((i) => i.id === want);
    if (n >= 0 && wanted.current !== want) {
      wanted.current = want; // once: a later refresh leaves the cursor where it is
      setAt(n);
      anchor.current = n;
      reveal(n);
      choose(new Set([want]));
    } else choose(new Set(items.filter((i) => sel.has(i.id)).map((i) => i.id)));
  }, [items, want]);

  function key(e: KeyboardEvent) {
    const page = Math.max(1, Math.floor(view.height / row) - 1);
    const item = items[cursor];
    const picked = items.filter((i) => sel.has(i.id));
    if (e.key === "ArrowUp" && e.altKey) onUp();
    else if (e.key === "ArrowDown") move(sel.size ? cursor + 1 : cursor, e);
    else if (e.key === "ArrowUp") move(cursor - 1, e);
    else if (e.key === "PageDown") move(cursor + page, e);
    else if (e.key === "PageUp") move(cursor - page, e);
    else if (e.key === "Home") move(0, e);
    else if (e.key === "End") move(items.length - 1, e);
    else if (e.key === "Enter") onOpen(item);
    else if (e.key === "Backspace") onUp();
    else if (e.key === " ") toggle(cursor);
    else if (e.key === "F2") onRename(item);
    else if (e.key === "F5") onRefresh();
    else if (e.key === "Delete") onDelete(picked.length ? picked : [item]);
    else if (e.key === "a" && (e.ctrlKey || e.metaKey)) choose(new Set(items.map((i) => i.id)));
    else return;
    e.preventDefault();
  }

  return (
    <div
      ref={box}
      class="pp-list"
      role="listbox"
      tabIndex={0}
      aria-label={label}
      aria-multiselectable="true"
      aria-activedescendant={cursor >= first && cursor < last ? `${uid}-${cursor}` : undefined}
      onScroll={(e) => {
        const top = e.currentTarget.scrollTop;
        const height = e.currentTarget.clientHeight;
        const nextFirst = Math.max(0, Math.min(items.length - 1, Math.floor(top / row)) - SPARE);
        const nextLast = Math.min(items.length, Math.ceil((top + height) / row) + SPARE);
        if (nextFirst !== first || nextLast !== last) setView({ top, height });
      }}
      onKeyDown={key}
    >
      <div ref={before} />
      {items.slice(first, last).map((i, k) => {
        const n = first + k;
        const Icon = /^[A-Z]:\/$/.test(i.id) ? HardDrive : i.dir ? Folder : FileIcon;
        return (
          <div
            key={i.id}
            id={`${uid}-${n}`}
            class={`pp-row${sel.has(i.id) ? " on" : ""}${n === cursor ? " at" : ""}`}
            role="option"
            aria-selected={sel.has(i.id)}
            aria-setsize={items.length}
            aria-posinset={n + 1}
            title={i.link ? `${i.name} → ${i.link}` : i.name}
            onClick={(e) => (e.ctrlKey || e.metaKey ? toggle(n) : move(n, e))}
            onDblClick={() => onOpen(i)}
          >
            <label class="pp-tick" onClick={(e) => e.stopPropagation()} onDblClick={(e) => e.stopPropagation()}>
              <input type="checkbox" checked={sel.has(i.id)} aria-label={`Select ${i.name}`} onChange={() => toggle(n)} />
            </label>
            <Icon size={17} aria-hidden="true" />
            <span class="pp-name">{i.name}</span>
            <small class="pp-size">{i.dir ? "" : bytes(i.size)}</small>
            <small class="pp-date">{day(i.modified)}</small>
          </div>
        );
      })}
      <div ref={after} />
    </div>
  );
}
