// The right-click menu of the Apps list.
import { useEffect, useLayoutEffect, useRef } from "preact/hooks";
import { useDismiss } from "../../../src/dismiss";

export type MenuItem = {
  label: string;
  run: () => void;
  off?: boolean;
  danger?: boolean;
  on?: boolean;
} | null;

export function RowMenu({ x, y, title, items, onClose }: { x: number; y: number; title?: string; items: MenuItem[]; onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useDismiss(ref, true, onClose);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    el.style.left = `${Math.max(8, Math.min(x, innerWidth - el.offsetWidth - 8))}px`;
    el.style.top = `${Math.max(8, Math.min(y, innerHeight - el.offsetHeight - 8))}px`;
  }, [x, y]);
  useEffect(() => {
    addEventListener("resize", onClose);
    return () => removeEventListener("resize", onClose);
  }, [onClose]);
  return (
    <div
      ref={ref}
      class="ap-menu"
      role="menu"
      aria-label={title ? `${title} actions` : "Actions"}
      tabIndex={-1}
      onContextMenu={(e) => e.preventDefault()}
    >
      {title && <strong class="ap-menuhead">{title}</strong>}
      {items.map((m, i) =>
        m ? (
          <button
            key={m.label}
            type="button"
            role={m.on == null ? "menuitem" : "menuitemradio"}
            aria-checked={m.on}
            class={`ap-menuitem${m.danger ? " danger" : ""}`}
            disabled={m.off}
            onClick={() => {
              onClose();
              m.run();
            }}
          >
            <span>{m.label}</span>
            {m.on && <span aria-hidden="true">✓</span>}
          </button>
        ) : (
          <hr key={`line-${i}`} />
        ),
      )}
    </div>
  );
}
