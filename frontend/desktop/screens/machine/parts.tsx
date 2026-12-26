// The list on the left, the chosen row's details on the right, and the few things every section needs.
import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { call } from "../../../src/api";
import { confirmed } from "../../../src/confirm-you";
import { ask } from "../../../src/modal";
import type { Tone } from "../../../src/types";
import { errText, toneClass } from "../../pieces";
import { refreshAfter } from "../../../src/crash";

export type Action = { label: string; run: () => void; danger?: boolean; disabled?: boolean };
export type Item = {
  id: string;
  group?: string;
  title: string;
  sub?: string;
  tone?: Tone;
  danger?: boolean; // takes something away: its name stands out in the warning color
  fix?: Action;
  menu?: Action[];
  del?: Action; // what the Delete key does
  detail: () => ComponentChildren;
};

export const op = <T,>(id: string, input: Record<string, unknown> = {}) => confirmed(() => call<T>(id, input));

/** One action at a time, with what it said. */
export function useAct(after?: () => unknown) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  async function run<T>(fn: () => Promise<T>, done: string | ((r: T) => string) = "Saved."): Promise<T | undefined> {
    setBusy(true);
    setError("");
    setNote("");
    try {
      const r = await fn();
      const stale = await refreshAfter(() => after?.());
      setNote((typeof done === "function" ? done(r) : done) + stale);
      return r;
    } catch (e) {
      setError(errText(e));
      return undefined;
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, note, run };
}
export type Act = ReturnType<typeof useAct>;

export function Said({ act }: { act: { error: string; note: string } }) {
  return (
    <>
      {act.error && <p class="dk-err" role="alert">{act.error}</p>}
      {act.note && <p class="dk-ok" role="status">{act.note}</p>}
    </>
  );
}

export function confirmAsk(title: string, text: string, button: string, danger = false, typed = ""): Promise<boolean | undefined> {
  return ask<boolean>(title, (close) => <Sure text={text} button={button} danger={danger} typed={typed} close={close} />);
}

function Sure({ text, button, danger, typed, close }: { text: string; button: string; danger: boolean; typed: string; close: (ok?: boolean) => void }) {
  const [value, setValue] = useState("");
  const ready = !typed || value.trim() === typed;
  return (
    <form class="dk-form" onSubmit={(e) => (e.preventDefault(), ready && close(true))}>
      <p>{text}</p>
      {typed && (
        <label class="dk-field">
          <span>Type <strong>{typed}</strong> to confirm</span>
          <input value={value} autoFocus autoComplete="off" onInput={(e) => setValue(e.currentTarget.value)} />
        </label>
      )}
      <div class="dk-actions">
        <button type="submit" class={`dk-btn ${danger ? "danger" : "primary"}`} disabled={!ready}>{button}</button>
        <button type="button" class="dk-btn" onClick={() => close()}>Cancel</button>
      </div>
    </form>
  );
}

export function Btn({ children, onClick, kind = "", disabled, submit }: { children: ComponentChildren; onClick?: () => void; kind?: "" | "primary" | "danger"; disabled?: boolean; submit?: boolean }) {
  return <button type={submit ? "submit" : "button"} class={`dk-btn mt-btn ${kind}`} disabled={disabled} onClick={onClick}>{children}</button>;
}

export function Facts({ rows }: { rows: [string, ComponentChildren][] }) {
  return (
    <dl class="mt-facts">
      {rows.filter(([, v]) => v !== "" && v != null && v !== false).map(([k, v], i) => (
        <div key={i} class="mt-fact">
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Table({ head, rows }: { head: string[]; rows: ComponentChildren[][] }) {
  return (
    <table class="mt-table">
      <thead><tr>{head.map((h) => <th key={h}>{h}</th>)}</tr></thead>
      <tbody>{rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j} data-label={head[j]} title={typeof c === "string" ? c : undefined}>{c}</td>)}</tr>)}</tbody>
    </table>
  );
}

function Menu({ at, actions, close }: { at: { x: number; y: number }; actions: Action[]; close: () => void }) {
  const list = useRef<HTMLDivElement>(null);
  useEffect(() => {
    list.current?.querySelector("button")?.focus();
    const away = (e: Event) => !list.current?.contains(e.target as Node) && close();
    addEventListener("pointerdown", away, true);
    addEventListener("resize", close);
    return () => {
      removeEventListener("pointerdown", away, true);
      removeEventListener("resize", close);
    };
  }, []);
  // Touch menus use taller buttons; below 600 px they also keep an 8 px margin from the screen edge.
  const touch = innerWidth <= 600 || matchMedia("(hover: none)").matches;
  const width = 230;
  const itemH = touch ? 48 : 34;
  const x = touch ? Math.max(8, Math.min(at.x, innerWidth - width - 8)) : Math.max(0, Math.min(at.x, innerWidth - width));
  const y = touch ? Math.max(8, Math.min(at.y, innerHeight - actions.length * itemH - 24)) : Math.max(0, Math.min(at.y, innerHeight - actions.length * itemH - 16));
  function key(e: KeyboardEvent) {
    if (e.key === "Escape" || e.key === "Tab") {
      e.preventDefault();
      return close();
    }
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    const all = [...(list.current?.querySelectorAll("button") ?? [])];
    const i = all.indexOf(document.activeElement as HTMLButtonElement);
    all[(i + (e.key === "ArrowDown" ? 1 : -1) + all.length) % all.length]?.focus();
  }
  // The content policy allows no style attributes, so an SVG places the menu.
  return (
    <svg class="mt-menulayer">
      <foreignObject x={x} y={y} width={width} height={actions.length * itemH + 16}>
        <div class="mt-menu" role="menu" ref={list} onKeyDown={key}>
          {actions.map((a) => (
            <button key={a.label} type="button" role="menuitem" disabled={a.disabled} class={a.danger ? "mt-danger" : ""} onClick={() => (close(), a.run())}>{a.label}</button>
          ))}
        </div>
      </foreignObject>
    </svg>
  );
}

const actionsOf = (i: Item) => [i.fix, ...(i.menu ?? []), i.del].filter((a, n, all): a is Action => !!a && all.findIndex((b) => b?.label === a.label) === n);

export function Split({ items, label, empty, top, closed = [] }: { items: Item[]; label: string; empty?: string; top?: ComponentChildren; closed?: string[] }) {
  const [chosen, setChosen] = useState("");
  const [shut, setShut] = useState<string[]>(closed);
  const [menu, setMenu] = useState<{ x: number; y: number; id: string } | null>(null);
  const list = useRef<HTMLDivElement>(null);
  const detail = useRef<HTMLDivElement>(null);
  const visible = items.filter((i) => !shut.includes(i.group ?? ""));
  const current = items.find((i) => i.id === chosen) ?? visible[0] ?? items[0];
  const tabStop = visible.includes(current) ? current : visible[0];
  const focusRow = (id: string) => [...(list.current?.querySelectorAll<HTMLElement>("[data-id]") ?? [])].find((r) => r.dataset.id === id)?.focus();

  // Keep the shown row chosen, so a row that changes group after a fix stays open with its result.
  useEffect(() => {
    if (current && current.id !== chosen) setChosen(current.id);
    if (detail.current) detail.current.scrollTop = 0;
  }, [current?.id]);

  function pick(id: string) {
    setChosen(id);
    if (matchMedia("(max-width: 600px), (hover: none) and (pointer: coarse) and (max-height: 600px)").matches) {
      requestAnimationFrame(() => detail.current?.scrollIntoView({ block: "start" }));
    }
  }

  function key(e: KeyboardEvent, item: Item) {
    const i = visible.indexOf(item);
    const to = e.key === "ArrowDown" ? visible[i + 1] : e.key === "ArrowUp" ? visible[i - 1] : e.key === "Home" ? visible[0] : e.key === "End" ? visible[visible.length - 1] : null;
    if (to) {
      e.preventDefault();
      setChosen(to.id);
      focusRow(to.id);
    } else if (e.key === "Enter") {
      e.preventDefault();
      setChosen(item.id);
      detail.current?.focus();
    } else if (e.key === "Delete" && item.del && !item.del.disabled) {
      e.preventDefault();
      item.del.run();
    } else if (e.key === "ContextMenu" || (e.shiftKey && e.key === "F10")) {
      e.preventDefault();
      const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
      if (actionsOf(item).length) setMenu({ x: r.left + 20, y: r.bottom, id: item.id });
    }
  }

  const menuItem = menu && items.find((i) => i.id === menu.id);
  let group = "";
  return (
    <div class="mt-split ph-split">
      <div class="mt-left">
        {top && <div class="mt-top">{top}</div>}
        <div class="mt-list" role="listbox" aria-label={label} ref={list}>
          {!items.length && <p class="dk-muted mt-pad">{empty}</p>}
          {items.map((item) => {
            const head = item.group && item.group !== group ? item.group : "";
            group = item.group ?? "";
            const hidden = shut.includes(group);
            return (
              <div key={item.id} class="mt-slot">
                {head && (
                  <button type="button" class="mt-group" aria-expanded={!hidden} onClick={() => setShut(hidden ? shut.filter((g) => g !== head) : [...shut, head])}>
                    {head} <span>{items.filter((i) => i.group === head).length}</span>
                  </button>
                )}
                {!hidden && (
                  <div
                    data-id={item.id}
                    class={`mt-row${current === item ? " on" : ""}${item.danger ? " danger" : ""}`}
                    role="option"
                    aria-selected={current === item}
                    tabIndex={tabStop === item ? 0 : -1}
                    title={item.sub ? `${item.title}: ${item.sub}` : item.title}
                    onClick={() => pick(item.id)}
                    onKeyDown={(e) => key(e, item)}
                    onContextMenu={(e) => {
                      e.preventDefault();
                      setChosen(item.id);
                      if (actionsOf(item).length) setMenu({ x: e.clientX, y: e.clientY, id: item.id });
                    }}
                  >
                    <span class={`mt-dot ${item.tone ? toneClass(item.tone) : "none"}`} aria-hidden="true" />
                    <span class="mt-name">{item.title}</span>
                    {item.sub && <span class="mt-sub">{item.sub}</span>}
                    {actionsOf(item).length > 0 && (
                      <button
                        type="button"
                        class="mt-touch-actions"
                        aria-label={`Actions for ${item.title}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          setChosen(item.id);
                          const r = e.currentTarget.getBoundingClientRect();
                          setMenu({ x: r.left, y: r.bottom, id: item.id });
                        }}
                      >
                        Actions
                      </button>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
      <div class="mt-detail" ref={detail} tabIndex={-1} onKeyDown={(e) => e.key === "Escape" && current && focusRow(current.id)}>
        {current && (
          <div key={current.id} class="mt-body">
            <div class="mt-head">
              <h2 class="ph-section">{current.title}</h2>
              {current.fix && <Btn kind={current.fix.danger ? "danger" : "primary"} disabled={current.fix.disabled} onClick={current.fix.run}>{current.fix.label}</Btn>}
            </div>
            {current.detail()}
          </div>
        )}
      </div>
      {menu && menuItem && <Menu at={menu} actions={actionsOf(menuItem)} close={() => (setMenu(null), focusRow(menu.id))} />}
    </div>
  );
}
