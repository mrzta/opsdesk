// The right-click menu of a device row.
import { useEffect, useLayoutEffect, useRef } from "preact/hooks";
import { useDismiss } from "../../../src/dismiss";

export type MenuItem = { label: string; run: () => void; off?: boolean; danger?: boolean };

export function RowMenu({ x, y, title, items, onClose }: { x: number; y: number; title: string; items: MenuItem[]; onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useDismiss(ref, true, onClose);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (window.matchMedia("(max-width: 600px)").matches) {
      el.style.left = "";
      el.style.top = "";
      return;
    }
    el.style.left = `${Math.max(8, Math.min(x, innerWidth - el.offsetWidth - 8))}px`;
    el.style.top = `${Math.max(8, Math.min(y, innerHeight - el.offsetHeight - 8))}px`;
  }, [x, y]);
  useEffect(() => {
    addEventListener("resize", onClose);
    return () => removeEventListener("resize", onClose);
  }, [onClose]);
  return (
    <div ref={ref} class="mp-menu" role="menu" aria-label={`${title} actions`} tabIndex={-1} onContextMenu={(e) => e.preventDefault()}>
      <strong class="mp-menuhead">{title}</strong>
      {items.map((m) => (
        <button
          key={m.label}
          type="button"
          role="menuitem"
          class={`mp-menuitem${m.danger ? " danger" : ""}`}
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
