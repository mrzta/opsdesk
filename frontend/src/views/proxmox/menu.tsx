// The Proxmox screen's row menu, and the keys that move between rows.
import { useEffect, useLayoutEffect, useRef } from "preact/hooks";
import { useDismiss } from "../../dismiss";

export type MenuItem = { label: string; run: () => void; off?: boolean; on?: boolean; danger?: boolean } | null;
export type MenuAt = { x: number; y: number; title?: string; items: MenuItem[] };

export function Menu({ at, onClose }: { at: MenuAt; onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useDismiss(ref, true, onClose);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    el.style.left = `${Math.max(8, Math.min(at.x, innerWidth - el.offsetWidth - 8))}px`;
    el.style.top = `${Math.max(8, Math.min(at.y, innerHeight - el.offsetHeight - 8))}px`;
  }, [at]);
  useEffect(() => {
    const on = () => onClose();
    addEventListener("resize", on);
    return () => removeEventListener("resize", on);
  }, [onClose]);
  return (
    <div ref={ref} class="dk-menu px-menu" role="menu" aria-label={at.title ? `${at.title} actions` : "Actions"} tabIndex={-1} onContextMenu={(e) => e.preventDefault()}>
      {at.title && <strong class="px-menuhead">{at.title}</strong>}
      {at.items.map((m, i) =>
        m ? (
          <button
            key={`${m.label}-${i}`}
            type="button"
            role={m.on == null ? "menuitem" : "menuitemradio"}
            aria-checked={m.on}
            class={`dk-menuitem px-menuitem${m.danger ? " px-danger" : ""}`}
            disabled={m.off}
            onClick={() => {
              onClose();
              m.run();
            }}
          >
            <span class="px-cut">{m.label}</span>
            {m.on && <span aria-hidden="true">✓</span>}
          </button>
        ) : (
          <hr key={`line-${i}`} />
        ),
      )}
    </div>
  );
}

/** Where a row's menu opens: at the pointer, or under the row when the keyboard asked for it. */
export function menuPoint(e: MouseEvent | KeyboardEvent): { x: number; y: number } {
  const x = e instanceof MouseEvent ? e.clientX : 0;
  const y = e instanceof MouseEvent ? e.clientY : 0;
  if (x || y) return { x, y };
  const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
  return { x: r.left + 24, y: r.bottom };
}

/** Arrows, Home and End move between the rows of a list; rows are the [data-row] elements. */
export function moveRows(e: KeyboardEvent) {
  if (!["ArrowUp", "ArrowDown", "Home", "End", "Left", "Right"].includes(e.key)) return;
  const rows = [...(e.currentTarget as HTMLElement).querySelectorAll<HTMLElement>("[data-row]")];
  if (!rows.length) return;
  e.preventDefault();
  const i = rows.indexOf(document.activeElement as HTMLElement);
  const step = e.key === "ArrowDown" || e.key === "Right" ? 1 : -1;
  const next = e.key === "Home" ? 0 : e.key === "End" ? rows.length - 1 : Math.max(0, Math.min(rows.length - 1, i + step));
  rows[next]?.focus();
}
