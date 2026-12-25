// The left pane: one search, the rows grouped and problems first.
import { useRef } from "preact/hooks";
import { MoreHorizontal } from "lucide-preact";
import { toneClass } from "../../pieces";
import { CheckIcon, ContainerIcon, StackIcon } from "./icon";
import { groupItems, type Item } from "./items";

type Props = {
  part: "stacks" | "containers";
  items: Item[];
  query: string;
  onQuery: (value: string) => void;
  selected: string | null;
  onSelect: (key: string) => void;
  /** A press on the row: also opens it on a phone, where the list and the details take turns. */
  onOpen: (key: string) => void;
  onContext: (item: Item, x: number, y: number) => void;
  onDelete: (item: Item) => void;
  onEnter: (key: string) => void;
  onEscape: () => void;
  loading: boolean;
  errors: string[];
  notes?: string[];
};

export function AppsList(props: Props) {
  const { part, items, query, onQuery, selected, onSelect, onOpen, onContext, onDelete, onEnter, onEscape, loading, errors, notes = [] } = props;
  const groups = groupItems(items);
  const things = part === "containers" ? "Containers" : "Stacks";
  const find = part === "containers" ? "Find a container" : "Find a stack";
  const flat = groups.flatMap((g) => g.rows.map((r) => r.key));
  const rowRefs = useRef(new Map<string, HTMLButtonElement>());
  const listRef = useRef<HTMLDivElement>(null);

  function move(step: number) {
    if (!flat.length) return;
    const at = selected ? flat.indexOf(selected) : -1;
    const next = Math.max(0, Math.min(flat.length - 1, (at < 0 ? (step > 0 ? -1 : 0) : at) + step));
    const key = flat[next];
    onSelect(key);
    requestAnimationFrame(() => rowRefs.current.get(key)?.scrollIntoView({ block: "nearest" }));
  }

  function onKeyDown(e: KeyboardEvent) {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      move(1);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      move(-1);
    } else if (e.key === "Home") {
      e.preventDefault();
      if (flat[0]) onSelect(flat[0]);
    } else if (e.key === "End") {
      e.preventDefault();
      if (flat.length) onSelect(flat[flat.length - 1]);
    } else if (e.key === "Enter" && selected) {
      e.preventDefault();
      onEnter(selected);
    } else if (e.key === "Delete" && selected) {
      const item = items.find((i) => i.key === selected);
      if (item) {
        e.preventDefault();
        onDelete(item);
      }
    } else if (e.key === "Escape") {
      e.preventDefault();
      onEscape();
    }
  }

  return (
    <aside class="ap-side" aria-label={`${things} list`}>
      <input
        class="ap-search"
        type="search"
        placeholder={find}
        aria-label={find}
        value={query}
        onInput={(e) => onQuery(e.currentTarget.value)}
        onKeyDown={(e) => {
          if (e.key === "Escape" && query) {
            e.preventDefault();
            onQuery("");
          } else if (e.key === "ArrowDown") {
            e.preventDefault();
            listRef.current?.focus();
            move(1);
          } else if (e.key === "Enter" && flat[0]) {
            onSelect(flat[0]);
            onEnter(flat[0]);
          }
        }}
      />
      {errors.map((text, i) => <p class="ap-err ap-sideerr" role="alert" key={`${i}-${text}`}>{text}</p>)}
      {notes.map((text) => <p class="ap-muted ap-sideerr" key={text}>{text}</p>)}
      <div class="ap-list" ref={listRef} role="listbox" aria-label={things} tabIndex={0} onKeyDown={onKeyDown}>
        {loading && !items.length && <p class="ap-muted ap-pad">Loading…</p>}
        {!loading && !items.length && (
          <p class="ap-muted ap-pad">{query.trim() ? `Nothing matches “${query.trim()}”.` : `No ${things.toLowerCase()} yet.`}</p>
        )}
        {groups.map(({ group, rows }) => (
          <div key={group} class="ap-group" role="group" aria-label={group}>
            <div class="ap-grouphead">
              <span>{group}</span>
              <span class="ap-groupn">{rows.length}</span>
            </div>
            {rows.map((item) => (
              <div key={item.key} class="ap-rowwrap">
                <button
                  ref={(el) => {
                    if (el) rowRefs.current.set(item.key, el);
                    else rowRefs.current.delete(item.key);
                  }}
                  type="button"
                  role="option"
                  aria-selected={selected === item.key}
                  class={`ap-row${selected === item.key ? " on" : ""}`}
                  title={`${item.name}, ${item.where}: ${item.label}`}
                  onClick={() => onOpen(item.key)}
                  onDblClick={() => onEnter(item.key)}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    onSelect(item.key);
                    onContext(item, e.clientX, e.clientY);
                  }}
                >
                  {item.kind === "check" ? <CheckIcon service={item.check} /> : item.kind === "stack" ? <StackIcon /> : <ContainerIcon />}
                  <span class="ap-rowname">{item.name}</span>
                  {item.where && <span class={`ap-rowwhere${item.kind === "check" ? " wide" : ""}`}>{item.where}</span>}
                  <span class={`ap-rowstate ${toneClass(item.tone)}`}>{item.label}</span>
                </button>
                <button
                  type="button"
                  class="ap-rowmore touch-more"
                  aria-label={`Actions for ${item.name}`}
                  aria-haspopup="menu"
                  onClick={(e) => {
                    const box = e.currentTarget.getBoundingClientRect();
                    onSelect(item.key);
                    onContext(item, box.left, box.bottom + 4);
                  }}
                >
                  <MoreHorizontal size={18} aria-hidden="true" />
                </button>
              </div>
            ))}
          </div>
        ))}
      </div>
    </aside>
  );
}
