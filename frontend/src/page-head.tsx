// The top of every page, the same on the website and in the Windows app: title, one line about its
// state, buttons on the right, then the tabs. Pages never draw their own.
import type { ComponentChildren } from "preact";
import { useEffect, useRef } from "preact/hooks";
import { currentInView } from "./ui";
import "./page-head.css";

export type HeadTab = { label: string; href: string; on: boolean; count?: number; small?: string };

/** One row of tabs. A page inside a machine or a stack uses it on its own; every other page passes `tabs`. */
export function PageTabs({ tabs, label }: { tabs: HeadTab[]; label: string }) {
  const row = useRef<HTMLElement>(null);
  const mark = () => {
    const el = row.current;
    if (!el) return;
    el.toggleAttribute("data-more-left", el.scrollLeft > 1);
    el.toggleAttribute("data-more-right", el.scrollLeft + el.clientWidth < el.scrollWidth - 1);
  };
  useEffect(() => {
    const el = row.current;
    if (!el) return;
    currentInView(el); // once: a later redraw must not move what someone scrolled
    const watch = new ResizeObserver(mark);
    watch.observe(el);
    const changes = new MutationObserver(mark);
    changes.observe(el, { subtree: true, childList: true, characterData: true });
    mark();
    return () => {
      watch.disconnect();
      changes.disconnect();
    };
  }, []);
  return (
    <nav class="ph-tabs" ref={row} onScroll={mark} aria-label={label}>
      {tabs.map((t) => (
        <a key={t.href} href={t.href} aria-current={t.on ? "page" : undefined}>
          {t.label}
          {t.small && <small>{t.small}</small>}
          {!!t.count && <small>{t.count}</small>}
        </a>
      ))}
    </nav>
  );
}

export function PageHead({ title, status, tone, icon, actions, tabs, back }: {
  title: ComponentChildren; // the menu's word for the page, or the name of the one thing it shows
  status?: ComponentChildren; // what matters now, in one line
  tone?: "warn" | "bad"; // colours the status line only
  icon?: ComponentChildren;
  actions?: ComponentChildren;
  tabs?: HeadTab[];
  back?: { label: string; href: string }; // the list this one thing comes from
}) {
  return (
    <header class="ph">
      <div class="ph-top">
        {icon && <span class="ph-icon">{icon}</span>}
        <div class="ph-name">
          {back && <a class="ph-back" href={back.href}>{back.label}</a>}
          <h1>{title}</h1>
          <p class={`ph-status${tone ? ` ${tone}` : ""}`}>{status}</p>
        </div>
        {actions && <div class="ph-actions">{actions}</div>}
      </div>
      {!!tabs?.length && <PageTabs tabs={tabs} label="Parts of this page" />}
    </header>
  );
}
