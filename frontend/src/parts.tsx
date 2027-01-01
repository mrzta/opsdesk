// Small parts that every page uses: badges, what can be copied, rows of facts, empty and loading states, and short notes at the bottom.
import { Check, Copy as CopyIcon, X } from "lucide-preact";
import type { ComponentChildren } from "preact";
import { useEffect, useState } from "preact/hooks";
import { copyText, failText } from "./crash";

export type Tone = "" | "good" | "warn" | "bad" | "accent";

export const Badge = ({ tone = "", title, children }: { tone?: Tone; title?: string; children: ComponentChildren }) => (
  <span class={`badge ${tone}`} title={title}>{children}</span>
);

export const Mark = () => <img class="mark" src="/static/icon.svg" width={32} height={32} alt="" />;

/** A value that a click copies. `what` is its name for a screen reader, like "the address". */
export function Copy({ text, what, mono = true }: { text: string; what: string; mono?: boolean }) {
  const [said, setSaid] = useState("");
  const copy = async () => {
    setSaid((await copyText(text)) ? "Copied" : "Select it and copy it by hand");
    setTimeout(() => setSaid(""), 1600);
  };
  return (
    <button type="button" class={`copy${mono ? " mono" : ""}${said ? " done" : ""}`} title={`Copy ${what}: ${text}`} aria-label={`Copy ${what}, ${text}`} onClick={() => void copy()}>
      <span>{text}</span>
      {said ? <Check size={14} aria-hidden="true" /> : <CopyIcon size={14} aria-hidden="true" />}
      <span class="unseen" role="status">{said}</span>
    </button>
  );
}

/** A part of the settings: its name, what it is for, and a box below. The name takes the focus when the section is opened. */
export const Section = ({ title, lead, children }: { title: string; lead?: ComponentChildren; children: ComponentChildren }) => (
  <section class="section">
    <header><h2 tabIndex={-1}>{title}</h2>{lead && <p class="muted">{lead}</p>}</header>
    {children}
  </section>
);

/** A part of a panel with a heading, and its facts below. */
export const Group = ({ title, children }: { title: string; children: ComponentChildren }) => (
  <section class="group"><h3>{title}</h3>{children}</section>
);

/** What it is on the left, its value beside it, and what can be done about it on the right. */
export const Fact = ({ name, children, note, act }: { name: string; children?: ComponentChildren; note?: ComponentChildren; act?: ComponentChildren }) => (
  <div class="fact">
    <span class="fact-name">{name}</span>
    <div class="fact-value">{children}{note && <small>{note}</small>}</div>
    {act}
  </div>
);

/** Something that needs the person: an icon, what it is, and the button for it. */
export const Notice = ({ tone = "", icon, title, children, act }: { tone?: Tone; icon: ComponentChildren; title: ComponentChildren; children?: ComponentChildren; act?: ComponentChildren }) => (
  <div class={`notice ${tone}`}>
    {icon}
    <div><strong>{title}</strong>{children && <small>{children}</small>}</div>
    {act && <span class="notice-acts">{act}</span>}
  </div>
);

export const Empty = ({ icon, title, children }: { icon: ComponentChildren; title: string; children?: ComponentChildren }) => (
  <div class="empty">{icon}<strong>{title}</strong>{children}</div>
);

/** Grey lines where rows will be, so that nothing jumps when they come. */
export const Waiting = ({ rows = 4 }: { rows?: number }) => (
  <div class="waiting" role="status" aria-label="Loading">{Array.from({ length: rows }, (_, i) => <i key={i} />)}</div>
);

// ---- notes at the bottom, for what is done without a window of its own

type Note = { id: number; text: string; bad: boolean };
let notes: Note[] = [];
let seq = 0;
let redraw = () => {};
const drop = (id: number) => {
  notes = notes.filter((n) => n.id !== id);
  redraw();
};

/** A short note. One about a failure stays until it is closed. */
export function say(text: string, bad = false) {
  const id = ++seq;
  notes = [...notes.slice(-2), { id, text, bad }];
  redraw();
  if (!bad) setTimeout(() => drop(id), 5000);
}

/** One action straight from a menu: a note says how it went. */
export async function quick(run: () => Promise<unknown>, done: string, after: () => Promise<unknown>) {
  try {
    await run();
    await after();
    say(done);
  } catch (e) {
    say(failText(e), true);
  }
}

export function Notes() {
  const [, tick] = useState(0);
  useEffect(() => {
    redraw = () => tick((n) => n + 1);
    return () => void (redraw = () => {});
  }, []);
  return (
    <div class="notes">
      {notes.map((n) => (
        <p key={n.id} class={n.bad ? "note bad" : "note"} role={n.bad ? "alert" : "status"}>
          <span>{n.text}</span>
          <button type="button" class="icon" aria-label="Close this note" onClick={() => drop(n.id)}><X size={16} aria-hidden="true" /></button>
        </p>
      ))}
    </div>
  );
}
