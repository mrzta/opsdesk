// A lightweight slide-over for a tile or a vital: opens beside the page, closes with Esc or a click outside.
import { useEffect, useRef } from "preact/hooks";
import type { ComponentChildren } from "preact";
import { X } from "lucide-preact";
import { Boundary } from "../../boundary";

export function Drawer(props: { open: boolean; title: string; sub?: string; onClose: () => void; children: ComponentChildren }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (props.open && !d.open) d.showModal();
    else if (!props.open && d.open) d.close();
  }, [props.open]);
  return (
    <dialog
      ref={ref}
      class="drawer"
      aria-label={props.title}
      onClose={props.onClose}
      onClick={(e) => e.target === ref.current && props.onClose()}
    >
      {props.open && (
        <div class="drawer-body">
          <header class="drawer-head">
            <div>
              <h2>{props.title}</h2>
              {props.sub && <p class="muted">{props.sub}</p>}
            </div>
            <button type="button" class="drawer-x" aria-label="Close" onClick={props.onClose}>
              <X size={20} aria-hidden="true" />
            </button>
          </header>
          <Boundary name="side pane" reset={props.title}>{props.children}</Boundary>
        </div>
      )}
    </dialog>
  );
}
