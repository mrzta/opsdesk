// A panel that stays open on desktop and folds on a phone (for Packages and Containers).
import type { ComponentChildren } from "preact";
import { useEffect, useState } from "preact/hooks";

export function usePhone(): boolean {
  const query = "(max-width: 760px)";
  const [phone, setPhone] = useState(() => typeof window !== "undefined" && window.matchMedia(query).matches);
  useEffect(() => {
    const m = window.matchMedia(query);
    const on = () => setPhone(m.matches);
    m.addEventListener("change", on);
    return () => m.removeEventListener("change", on);
  }, []);
  return phone;
}

export function FoldPanel({
  folded,
  title,
  id,
  tools,
  children,
}: {
  folded: boolean;
  title: string;
  id: string;
  tools?: ComponentChildren;
  children: ComponentChildren;
}) {
  const [open, setOpen] = useState(false);
  if (!folded) {
    return (
      <section class="pn" id={id} aria-label={title}>
        <div class="pn-h">
          <h2 class="ph-section">{title}</h2>
          {tools}
        </div>
        {children}
      </section>
    );
  }
  return (
    <details
      class="pn uo-fold"
      id={id}
      open={open}
      onToggle={(e) => setOpen((e.currentTarget as HTMLDetailsElement).open)}
    >
      <summary class="pn-h">
        <h2 class="ph-section">{title}</h2>
        <span class="uo-fold-hint">{open ? "Hide" : "Show"}</span>
      </summary>
      {open && (
        <div class="uo-fold-body">
          {tools && <div class="uo-fold-tools">{tools}</div>}
          {children}
        </div>
      )}
    </details>
  );
}
