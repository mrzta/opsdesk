// Shared outside-press and Escape dismissal for menus and sheets.
import { useEffect, useRef } from "preact/hooks";

type Entry = {
  ref: { current: HTMLElement | null };
  close: () => void;
  opener: HTMLElement | null;
};

const stack: Entry[] = [];

function remove(entry: Entry) {
  const i = stack.indexOf(entry);
  if (i >= 0) stack.splice(i, 1);
}

/** Closes a menu, popover or sheet on Escape (the topmost only; focus goes back to what opened it) or a press outside.
 * In a `role="menu"` the arrow keys, Home and End move, and Tab closes. */
export function useDismiss(ref: { current: HTMLElement | null }, open: boolean, close: () => void): void {
  const closeRef = useRef(close);
  closeRef.current = close;

  useEffect(() => {
    if (!open) return;
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const entry: Entry = { ref, close: closeRef.current, opener };
    stack.push(entry);

    const pointer = (e: PointerEvent) => {
      if (!ref.current?.contains(e.target as Node)) closeRef.current();
    };
    const key = (e: KeyboardEvent) => {
      if (stack[stack.length - 1] !== entry) return;
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        closeRef.current();
        remove(entry);
        queueMicrotask(() => entry.opener?.isConnected && entry.opener.focus({ preventScroll: true }));
        return;
      }

      const menu = ref.current?.matches('[role="menu"]')
        ? ref.current
        : ref.current?.querySelector<HTMLElement>('[role="menu"]') ?? null;
      if (!menu) return;
      const all = [...menu.querySelectorAll<HTMLElement>('button:not(:disabled), [role="menuitem"]:not([aria-disabled="true"]), [role="menuitemradio"]:not([aria-disabled="true"]), a[href]')];
      if (!all.length) return;
      if (e.key === "Tab") {
        e.preventDefault();
        closeRef.current();
        remove(entry);
        queueMicrotask(() => entry.opener?.isConnected && entry.opener.focus({ preventScroll: true }));
      } else if (e.key === "ArrowDown" || e.key === "ArrowUp" || e.key === "Home" || e.key === "End") {
        e.preventDefault();
        const i = all.indexOf(document.activeElement as HTMLElement);
        const next = e.key === "ArrowDown"
          ? (i < 0 ? 0 : (i + 1) % all.length)
          : e.key === "ArrowUp"
            ? (i <= 0 ? all.length - 1 : i - 1)
            : e.key === "Home"
              ? 0
              : all.length - 1;
        all[next]?.focus({ preventScroll: true });
      }
    };

    document.addEventListener("pointerdown", pointer, true);
    document.addEventListener("keydown", key, true); // first, so that a menu can keep its keys from the page behind it
    if (ref.current?.matches('[role="menu"]') || ref.current?.querySelector('[role="menu"]')) {
      const menu = ref.current?.matches('[role="menu"]')
        ? ref.current
        : ref.current?.querySelector<HTMLElement>('[role="menu"]');
      menu?.focus({ preventScroll: true });
    }
    return () => {
      document.removeEventListener("pointerdown", pointer, true);
      document.removeEventListener("keydown", key, true);
      remove(entry);
    };
  }, [open, ref]);
}
