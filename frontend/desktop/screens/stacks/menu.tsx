// The right-click menu of a stack row: at the pointer, over everything, closed on Escape or a press outside.
import { useLayoutEffect, useRef } from "preact/hooks";
import { useDismiss } from "../../../src/dismiss";

export type StackMenuAt = { x: number; y: number; name: string };
export type MenuAction = { label: string; run: () => void; danger?: boolean; off?: boolean };

export function StackMenu({ at, items, onClose }: { at: StackMenuAt; items: MenuAction[]; onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useDismiss(ref, true, onClose);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    el.style.left = `${Math.max(8, Math.min(at.x, innerWidth - el.offsetWidth - 8))}px`;
    el.style.top = `${Math.max(8, Math.min(at.y, innerHeight - el.offsetHeight - 8))}px`;
  }, [at]);
  return (
    <div
      ref={ref}
      class="sk-menu"
      role="menu"
      aria-label={`${at.name} actions`}
      tabIndex={-1}
      onContextMenu={(e) => e.preventDefault()}
    >
      <strong class="sk-menuhead">{at.name}</strong>
      {items.map((item) => (
        <button
          key={item.label}
          type="button"
          role="menuitem"
          class={`sk-menuitem${item.danger ? " danger" : ""}`}
          disabled={item.off}
          onClick={() => {
            onClose();
            item.run();
          }}
        >
          {item.label}
        </button>
      ))}
    </div>
  );
}
