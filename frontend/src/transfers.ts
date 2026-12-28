// Copies and moves run on the server: their list comes from transfers.list, then live `job` events.
// The tray in progress.tsx shows them, so they are there after a reload and on another device.
import { call, read } from "./api";
import { type ServerTransfer, setTransfers } from "./progress";
import { onHello, onStream } from "./store";
import { startTask } from "./progress";

const list = new Map<string, ServerTransfer>();
const watchers = new Map<string, Set<(t: ServerTransfer) => void>>();

function notifyWatchers(t: ServerTransfer) {
  const set = watchers.get(t.id);
  if (!set) return;
  for (const w of [...set]) w(t);
}

async function load() {
  try {
    const r = await read<{ transfers: ServerTransfer[] }>("transfers.list");
    list.clear();
    for (const t of r.transfers) list.set(t.id, t);
    show();
    for (const t of r.transfers) notifyWatchers(t);
  } catch {
    // the next connection tries again
  }
}

let started = false;
export function startTransfers() {
  if (started) return;
  started = true;
  onStream("job", (data) => {
    const t = (data as { transfer?: ServerTransfer }).transfer;
    if (!t) return;
    list.set(t.id, t);
    show();
    notifyWatchers(t);
  });
  onStream("job_removed", (data) => {
    const id = String((data as { id: string }).id).replace(/^transfer:/, "");
    watchers.delete(id);
    if (list.delete(id)) show();
  });
  onHello(() => void load());
  void load();
}

/** A transfer the page just queued: call `done` when it has ended. Returns an unsubscribe callback. */
export function follow(id: string, done: (t: ServerTransfer) => void): () => void {
  void load(); // show it now rather than at the next poll of the stream
  const known = list.get(id);
  if (known && ["done", "failed", "stopped"].includes(known.state)) {
    done(known);
    return () => {};
  }
  const on = (n: ServerTransfer) => {
    if (n.id !== id || !["done", "failed", "stopped"].includes(n.state)) return;
    unsub();
    done(n);
  };
  let set = watchers.get(id);
  if (!set) {
    set = new Set();
    watchers.set(id, set);
  }
  set.add(on);
  const unsub = () => {
    const s = watchers.get(id);
    if (!s) return;
    s.delete(on);
    if (!s.size) watchers.delete(id);
  };
  return unsub;
}

async function act(what: "stop" | "retry" | "dismiss", id: string) {
  try {
    const r = await call<{ transfer?: ServerTransfer }>(`transfers.${what}`, { id }, true);
    if (what === "dismiss") list.delete(id);
    else if (r.transfer) list.set(id, r.transfer);
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    startTask("Transfer action failed").fail(message);
    await load();
    return;
  }
  show();
}
const acts = { stop: (id: string) => void act("stop", id), retry: (id: string) => void act("retry", id), dismiss: (id: string) => void act("dismiss", id) };
function show() {
  setTransfers([...list.values()].sort((a, b) => a.created - b.created), acts);
}
