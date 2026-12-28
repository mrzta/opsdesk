// Questions asked in a window over the page, answered through a promise, so an action that carries on
// after a page change can still ask.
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
  // The first one on screen: the Windows app keeps hidden pages beside the shown one.
  const to = [...document.querySelectorAll<HTMLElement>("main h1"), ...document.querySelectorAll<HTMLElement>("main")].find((e) => e.getClientRects().length);
  if (!to) return;
  if (!to.hasAttribute("tabindex")) to.tabIndex = -1;
  to.focus({ preventScroll: true });
}

function Modal({ m }: { m: Open }) {
  const ref = useRef<HTMLDialogElement>(null);
  const back = useRef(document.activeElement as HTMLElement | null);
  const backdropDown = useRef(false);
  const [locked, setLocked] = useState(false);
  const finish = (v?: unknown) => {
    open = open.filter((o) => o !== m);
    emit();
    m.done(v);
    back.current?.focus?.({ preventScroll: true });
    requestAnimationFrame(() => focusPage(back.current)); // the page may still be redrawing
  };
  const [working, setWorking] = useState(false);
  const busy = () => !!ref.current && isWorking(ref.current);
  const dismiss = () => {
    if (!locked && !busy()) finish();
  };
  useEffect(() => {
    const dlg = ref.current;
    if (!dlg) return;
    if (!dlg.open) dlg.showModal();
    const look = new MutationObserver(() => ref.current && setWorking(isWorking(ref.current)));
    look.observe(dlg, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ["disabled"] });
    return () => look.disconnect();
  }, []);
  // A second Escape closes a dialog whatever onCancel says: a busy window is put straight back.
  const closed = () => (locked || busy() ? ref.current?.showModal() : finish());
  return (
    <dialog
      ref={ref}
      class={`dlg${m.wide ? " wide" : ""}`}
      aria-label={m.title}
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
          <h2>{m.title}</h2>
          {!locked && !working && <button type="button" class="xbtn icon" aria-label="Close" onClick={dismiss}><X size={18} aria-hidden="true" /></button>}
        </header>
        {/* A window that fails while drawing can always be closed again. */}
        <Boundary name="dialog" onError={() => setLocked(false)}><Body draw={() => m.body(finish, setLocked)} /></Boundary>
      </div>
    </dialog>
  );
}

/** What a removal could not do, or switched off besides. A window, so it outlives the page that goes away.
 * The two class names each are the website's and the Windows app's. */
export function sayWarnings(warnings: string[] | undefined) {
  if (!warnings?.length) return;
  void ask<void>("Removed. Please note", (close) => (
    <>
      {[...new Set(warnings)].map((w) => <p key={w}>{w}</p>)}
      <div class="btn-row dk-actions"><button type="button" class="btn dk-btn" onClick={() => close()}>OK</button></div>
    </>
  ));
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
