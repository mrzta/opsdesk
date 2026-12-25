// The right-click menu of a row: its actions at the pointer.
import { useEffect, useLayoutEffect, useRef } from "preact/hooks";
import { useDismiss } from "../../../src/dismiss";

export type MenuItem = { label: string; run: () => void; off?: boolean; danger?: boolean };
export type MenuAt = { x: number; y: number; title?: string; items: MenuItem[] };

export function RowMenu({ at, onClose }: { at: MenuAt; onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useDismiss(ref, true, onClose);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    el.style.left = `${Math.max(8, Math.min(at.x, innerWidth - el.offsetWidth - 8))}px`;
    el.style.top = `${Math.max(8, Math.min(at.y, innerHeight - el.offsetHeight - 8))}px`;
  }, [at]);
  useEffect(() => {
    addEventListener("resize", onClose);
    return () => removeEventListener("resize", onClose);
  }, [onClose]);
  return (
    <div
      ref={ref}
      class="ak-menu"
      role="menu"
      aria-label={at.title ? `${at.title} actions` : "Actions"}
      tabIndex={-1}
      onContextMenu={(e) => e.preventDefault()}
    >
      {at.title && <strong class="ak-menuhead">{at.title}</strong>}
      {at.items.map((m) => (
        <button
          key={m.label}
          type="button"
          role="menuitem"
          class={`ak-menuitem${m.danger ? " danger" : ""}`}
          disabled={m.off}
          onClick={() => {
            onClose();
            m.run();
          }}
        >
          {m.label}
        </button>
      ))}
    </div>
  );
}
