// The right-click menu: at the pointer with a mouse, a sheet from the bottom on a phone.
import type { ComponentChildren } from "preact";
import { useEffect, useLayoutEffect, useRef } from "preact/hooks";
import { useDismiss } from "../../dismiss";
import "./phone-files.css";

export type MenuItem = { label: string; icon?: ComponentChildren; keys?: string; run: () => void; off?: boolean; danger?: boolean; on?: boolean } | null; // null: a line
export type MenuAt = { x: number; y: number; title?: string; items: MenuItem[] };

export function PopMenu({ at, onClose }: { at: MenuAt; onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useDismiss(ref, true, onClose);
  useLayoutEffect(() => {
    const el = ref.current!;
    const w = el.offsetWidth;
    const h = el.offsetHeight;
    el.style.left = `${Math.max(8, Math.min(at.x, innerWidth - w - 8))}px`;
    el.style.top = `${Math.max(8, Math.min(at.y, innerHeight - h - 8))}px`;
  }, [at]);
  useEffect(() => {
    addEventListener("resize", onClose);
    return () => {
      removeEventListener("resize", onClose);
    };
  }, [onClose]);
  return (
    <div class="pop" role="menu" aria-label={at.title ?? "Actions"} tabIndex={-1} ref={ref} onKeyDown={(e) => e.stopPropagation()} onContextMenu={(e) => e.preventDefault()}>
      {at.title && <strong>{at.title}</strong>}
      {at.items.map((m, i) =>
        m ? (
          <button key={m.label} type="button" role={m.on == null ? "menuitem" : "menuitemradio"} aria-checked={m.on} class={m.danger ? "danger" : ""} disabled={m.off} onClick={() => (onClose(), m.run())}>
            <span class="mi">{m.icon}</span>
            <span>{m.label}</span>
            {m.on ? <span aria-hidden="true">✓</span> : m.keys ? <kbd>{m.keys}</kbd> : null}
          </button>
        ) : (
          <hr key={`l${i}`} />
        ),
      )}
    </div>
  );
}
