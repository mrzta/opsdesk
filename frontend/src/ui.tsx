// Small shared pieces: skeleton loading rows and friendly empty states.
import type { ComponentChildren } from "preact";

// Placeholder rows while a page loads: calmer than a bare "Loading…" and it keeps the layout still.
export function Skeleton({ rows = 3, label = "Loading" }: { rows?: number; label?: string }) {
  return (
    <div class="skel" role="status" aria-live="polite" aria-label={label}>
      {Array.from({ length: rows }, (_, i) => (
        <span key={i} class={`skel-row w${(i % 3) + 1}`} />
      ))}
      <span class="sr-only">{label}…</span>
    </div>
  );
}

export function Empty({ title, children, action }: { title: string; children?: ComponentChildren; action?: ComponentChildren }) {
  return (
    <div class="empty">
      <strong>{title}</strong>
      {children && <p class="muted">{children}</p>}
      {action && <div class="btn-row">{action}</div>}
    </div>
  );
}

const watchedRows = new WeakSet<HTMLElement>();

/** For a row of tabs that can scroll sideways: keep the open one in view, also after switching. */
export function currentInView(row: HTMLElement | null) {
  if (!row) return;
  const show = () => {
    const on = row.querySelector<HTMLElement>("[aria-current=page], [aria-pressed=true]");
    if (on) row.scrollLeft += on.getBoundingClientRect().left - row.getBoundingClientRect().left - (row.clientWidth - on.offsetWidth) / 2;
  };
  show();
  if (watchedRows.has(row)) return;
  watchedRows.add(row); // the observer goes away with the row
  new MutationObserver(show).observe(row, { subtree: true, childList: true, attributes: true, attributeFilter: ["aria-current", "aria-pressed"] });
}
