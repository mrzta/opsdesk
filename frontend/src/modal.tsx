// Windows over the page. Most are questions, answered through a promise, so an action that carries on after a page change can still ask.
import { X } from "lucide-preact";
import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { Boundary } from "./boundary";

type Open = { id: number; title: string; wide: boolean; body: (close: (v?: unknown) => void, setLocked: (on: boolean) => void) => ComponentChildren; done: (v: unknown) => void };
let open: Open[] = [];
let seq = 0;
const listeners = new Set<() => void>();
const emit = () => listeners.forEach((l) => l());

/** Show a window; resolves with what `body` closes with, or undefined when it is dismissed.
 * A locked window (setLocked(true)) can only be closed by its own button: not Escape, the X or a click outside. */
export function ask<T>(
  title: string,
  body: (close: (v?: T) => void, setLocked: (on: boolean) => void) => ComponentChildren,
  wide = false,
): Promise<T | undefined> {
  return new Promise((done) => {
    open = [...open, { id: ++seq, title, wide, body: body as Open["body"], done: done as Open["done"] }];
    emit();
  });
}

/** The window's contents drawn as a part of their own, so the boundary around them also catches `body` itself. */
function Body({ draw }: { draw: () => ComponentChildren }) {
  return <>{draw()}</>;
}

/** A window at work: its own Cancel or Close is switched off, or a button says so ("Installing…"). Closed
 * now, it could no longer say that the work failed. */
function isWorking(window: HTMLElement): boolean {
  return [...window.querySelectorAll<HTMLButtonElement>("button:disabled")].some((b) => /^(cancel|close)$|ing\b[^…]*…$/i.test((b.getAttribute("aria-label") || b.textContent || "").trim()));
}

/** When what opened a window is gone (or was nothing), put focus on the page's heading, else its main area.
 * Never taken from something that has it by now, or from behind another window. */
function focusPage(opener: HTMLElement | null) {
  if (opener && opener !== document.body && opener.isConnected) return;
  if ((document.activeElement && document.activeElement !== document.body) || document.querySelector("dialog[open]")) return;
  const to = [...document.querySelectorAll<HTMLElement>("main h1"), ...document.querySelectorAll<HTMLElement>("main")].find((e) => e.getClientRects().length);
  if (!to) return;
  if (!to.hasAttribute("tabindex")) to.tabIndex = -1;
  to.focus({ preventScroll: true });
}

type WindowProps = { title: string; look?: "wide" | "side"; locked?: boolean; head?: ComponentChildren; finish: () => void; children: ComponentChildren };

/** One window: a question in the middle, or with look="side" the details of something, beside the page. */
export function Window({ title, look, locked = false, head, finish, children }: WindowProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const back = useRef<HTMLElement | null>(null); // what had the focus before
  const backdropDown = useRef(false);
  const gone = useRef(false);
  const [working, setWorking] = useState(false);
  const busy = () => !!ref.current && isWorking(ref.current);
  const dismiss = () => {
    if (!locked && !busy()) finish();
  };
  useEffect(() => {
    const dlg = ref.current;
    if (!dlg) return;
    back.current = document.activeElement as HTMLElement | null;
    if (!dlg.open) dlg.showModal();
    const look = new MutationObserver(() => ref.current && setWorking(isWorking(ref.current)));
    look.observe(dlg, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ["disabled"] });
    return () => {
      look.disconnect();
      gone.current = true;
      dlg.close(); // what is under an open window can't have the focus
      back.current?.focus?.({ preventScroll: true });
      requestAnimationFrame(() => focusPage(back.current)); // the page may still be redrawing
    };
  }, []);
  // A second Escape closes a dialog whatever onCancel says: a busy window is put straight back.
  const closed = () => {
    if (gone.current) return;
    if (locked || busy()) ref.current?.showModal();
    else finish();
  };
  return (
    <dialog
      ref={ref}
      class={look ? `dlg ${look}` : "dlg"}
      aria-label={title}
      onClose={closed}
      onCancel={(e) => (e.preventDefault(), dismiss())}
      onPointerDown={(e) => { backdropDown.current = e.target === ref.current; }}
      onClick={(e) => {
        const hit = backdropDown.current && e.target === ref.current;
        backdropDown.current = false;
        if (hit) dismiss();
      }}
    >
      <div class="dlg-in">
        <header>
          {head ?? <h2>{title}</h2>}
          {!locked && !working && <button type="button" class="icon" aria-label="Close" onClick={dismiss}><X size={18} aria-hidden="true" /></button>}
        </header>
        {children}
      </div>
    </dialog>
  );
}

function Modal({ m }: { m: Open }) {
  const [locked, setLocked] = useState(false);
  const finish = (v?: unknown) => {
    open = open.filter((o) => o !== m);
    emit();
    m.done(v);
  };
  return (
    <Window title={m.title} look={m.wide ? "wide" : undefined} locked={locked} finish={finish}>
      {/* A window that fails while drawing can always be closed again. */}
      <Boundary name="dialog" onError={() => setLocked(false)}><Body draw={() => m.body(finish, setLocked)} /></Boundary>
    </Window>
  );
}

export function Modals() {
  const [, tick] = useState(0);
  useEffect(() => {
    const on = () => tick((n) => n + 1);
    listeners.add(on);
    return () => void listeners.delete(on);
  }, []);
  return <>{open.map((m) => <Modal key={m.id} m={m} />)}</>;
}
