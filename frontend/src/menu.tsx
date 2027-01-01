// The three dots: what is needed less often. The browser keeps it above everything, and closes it on Escape or a click elsewhere.
import { Ellipsis } from "lucide-preact";
import { useRef, useState } from "preact/hooks";

export type Item = { text: string; run: () => void; danger?: boolean } | false;

export function Menu({ label, items }: { label: string; items: Item[] }) {
  const button = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false);
  const show = () => {
    const at = button.current!.getBoundingClientRect();
    const m = list.current!;
    m.showPopover();
    const under = at.bottom + 4 + m.offsetHeight <= innerHeight;
    m.style.top = `${Math.max(4, under ? at.bottom + 4 : at.top - 4 - m.offsetHeight)}px`;
    m.style.left = `${Math.max(4, at.right - m.offsetWidth)}px`;
    m.querySelector("button")?.focus();
  };
  const move = (e: KeyboardEvent) => {
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
    if (!step) return;
    e.preventDefault();
    const all = [...list.current!.querySelectorAll("button")];
    all[(all.indexOf(document.activeElement as HTMLButtonElement) + step + all.length) % all.length]?.focus();
  };
  return (
    <>
      <button ref={button} type="button" class="icon" aria-label={label} title="Actions" aria-haspopup="menu" aria-expanded={open} onClick={show}>
        <Ellipsis size={18} aria-hidden="true" />
      </button>
      <div ref={list} popover="auto" role="menu" class="menu" aria-label={label} onKeyDown={move} onToggle={(e) => setOpen((e as ToggleEvent).newState === "open")}>
        {items.map((i) => i && (
          <button type="button" role="menuitem" key={i.text} class={i.danger ? "danger" : ""} onClick={() => (list.current!.hidePopover(), i.run())}>{i.text}</button>
        ))}
      </div>
    </>
  );
}
