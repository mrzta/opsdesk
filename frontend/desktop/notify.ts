// Notifications to the Windows action centre for findings the desktop page already watches.
// The pure decision function is below; startNotify wires it to the store and the host program.
import { h, render } from "preact";
import { useEffect } from "preact/hooks";
import type { AttentionItem } from "../src/types";
import { useAttention } from "../src/store";
import { hearFinished } from "../src/progress";
import { hasHost, sendToHost } from "./bridge";

export type FindingNote = {
  action: "note";
  id: string;
  title: string;
  body: string;
  open: string;
  urgent: boolean;
};

export type FindingUnnote = { action: "unote"; id: string };
export type NotifyMessage = FindingNote | FindingUnnote;

const MAX_SEEN = 500;
const MAX_TITLE = 120;
const MAX_BODY = 300;
const MAX_ID = 200;
const MANY_ID = "attention:many";

function clip(value: string, most: number): string {
  const chars = Array.from(value);
  if (chars.length <= most) return value;
  return chars.slice(0, most - 1).join("") + "…";
}

function noteFor(item: AttentionItem): FindingNote {
  const target = item.target?.kind === "device" ? item.target : null;
  const id = target?.id ?? "";
  const ok = !!target && /^(?!\.+$)[A-Za-z0-9._:-]{1,128}$/.test(id);
  const open = ok ? `#/m/${id}` : "#/";
  return {
    action: "note",
    id: clip(item.id, MAX_ID),
    title: clip(item.title || item.subject || "Needs attention", MAX_TITLE),
    body: clip(item.detail || item.subject || "", MAX_BODY),
    open,
    urgent: item.tone === "bad",
  };
}

/**
 * Decide which bridge messages one full findings list produces.
 * `seen` is the remembered active warning ids, or null on the first run (or after broken data).
 * Not loaded or failed lists change nothing; the first list is only remembered.
 */
export function decideNotifications(
  items: AttentionItem[],
  loaded: boolean,
  error: string,
  seen: string[] | null,
): { messages: NotifyMessage[]; seen: string[] | null } {
  if (!loaded || error) {
    return { messages: [], seen };
  }
  const active = new Map<string, AttentionItem>();
  for (const item of items) {
    if (!item.dismissed && (item.tone === "warn" || item.tone === "bad") && !active.has(item.id)) {
      active.set(item.id, item);
    }
  }
  if (seen === null) {
    const baseline = [...active.keys()].slice(-MAX_SEEN);
    return { messages: [], seen: baseline };
  }
  const seenSet = new Set(seen);
  const removed: string[] = [];
  for (const id of seen) {
    if (id === MANY_ID ? !active.size : !active.has(id) && !removed.includes(id)) removed.push(id);
  }
  const fresh: AttentionItem[] = [];
  const freshIds = new Set<string>();
  for (const item of active.values()) {
    if (!seenSet.has(item.id) && !freshIds.has(item.id)) {
      freshIds.add(item.id);
      fresh.push(item);
    }
  }
  const messages: NotifyMessage[] = removed.map((id) => ({ action: "unote", id }));
  if (fresh.length > 3) {
    const titles = fresh.slice(0, 3).map((item) => clip(item.title || item.subject || "Needs attention", 80));
    messages.push({
      action: "note",
      id: MANY_ID,
      title: `${fresh.length} things need you`,
      body: [...titles, `and ${fresh.length - 3} more`].join("\n"),
      open: "#/",
      urgent: fresh.some((item) => item.tone === "bad"),
    });
  } else {
    for (const item of fresh) messages.push(noteFor(item));
  }
  const next: string[] = [];
  for (const id of seen) {
    if ((id === MANY_ID ? active.size : active.has(id)) && !next.includes(id)) next.push(id); // the note about several goes with the last of them
  }
  for (const item of fresh) {
    if (!next.includes(item.id)) next.push(item.id);
  }
  if (fresh.length > 3 && !next.includes(MANY_ID)) next.push(MANY_ID);
  const capped = next.length > MAX_SEEN ? next.slice(next.length - MAX_SEEN) : next;
  const same = capped.length === seen.length && capped.every((id, i) => id === seen[i]);
  return { messages, seen: same ? seen : capped };
}

const SEEN_KEY = "opsdesk.desktop.seen";

function loadSeen(): string[] | null {
  try {
    const raw = localStorage.getItem(SEEN_KEY);
    if (raw === null) return null;
    const value: unknown = JSON.parse(raw);
    if (!Array.isArray(value) || value.length > MAX_SEEN || value.some((id) => typeof id !== "string")) {
      return null;
    }
    return value as string[];
  } catch {
    return null;
  }
}

function saveSeen(seen: string[]) {
  try {
    localStorage.setItem(SEEN_KEY, JSON.stringify(seen));
  } catch {
    // Storage may be unavailable; notifications still work for this run.
  }
}

let started = false;

/** Start watching findings once, only inside the Windows host program. */
export function startNotify() {
  if (started) return;
  if (!hasHost()) return;
  started = true;
  // The program shows it only while its window is not in front.
  hearFinished((f) => sendToHost({ action: "finished", id: f.id, title: clip(f.title, MAX_TITLE), failed: f.failed, open: "#/" }));
  mountWatcher();
}

function mountWatcher() {
  let seen = loadSeen();
  function Watcher() {
    const { items, loaded, error } = useAttention();
    useEffect(() => {
      if (!loaded || error) return;
      const result = decideNotifications(items, loaded, error, seen);
      if (result.seen !== seen) {
        seen = result.seen;
        if (seen !== null) saveSeen(seen);
      }
      for (const message of result.messages) sendToHost(message);
    }, [items, loaded, error]);
    return null;
  }
  const host = document.createElement("div");
  host.hidden = true;
  document.body.append(host);
  render(h(Watcher, null), host);
}
