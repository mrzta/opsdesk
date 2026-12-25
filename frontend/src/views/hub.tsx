// Pieces every page shares with Overview: a row of key numbers and a section heading.
import type { ComponentChildren } from "preact";

export type FigItem = { value: ComponentChildren; label: ComponentChildren; href?: string };

export function Figs({ items, label = "Key numbers" }: { items: FigItem[]; label?: string }) {
  return (
    <section class="figs" aria-label={label}>
      {items.map((f, i) =>
        f.href ? (
          <a class="fig" href={f.href} key={i}>
            <strong>{f.value}</strong>
            <span class="muted">{f.label}</span>
          </a>
        ) : (
          <div class="fig" key={i}>
            <strong>{f.value}</strong>
            <span class="muted">{f.label}</span>
          </div>
        ),
      )}
    </section>
  );
}
