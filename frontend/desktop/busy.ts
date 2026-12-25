// Tells the host program when the page is busy: a terminal is open, or files are being
// uploaded, downloaded or copied. A page that loads anew starts as not busy.
import { read } from "../src/api";
import { uploading, type ServerTransfer } from "../src/progress";
import { onHello, onStream } from "../src/store";
import { hasHost, sendToHost } from "./bridge";

const holds = new Set<string>();
const transfers = new Map<string, string>();
let sent: boolean | null = null;
let started = false;

/** Hold the page busy while name is active (used for open terminal panes). */
export function holdBusy(name: string, on: boolean) {
  if (on) holds.add(name);
  else holds.delete(name);
  sync();
}

const live = (state: string) => state === "queued" || state === "running" || state === "stopping";

function busyNow(): boolean {
  if (holds.size > 0) return true;
  if (uploading()) return true;
  for (const state of transfers.values()) {
    if (live(state)) return true;
  }
  return false;
}

function sync() {
  if (!started) return;
  const on = busyNow();
  if (sent === on) return;
  sent = on;
  sendToHost({ action: "busy", on });
}

async function loadTransfers() {
  try {
    const r = await read<{ transfers: ServerTransfer[] }>("transfers.list");
    transfers.clear();
    for (const t of r.transfers) transfers.set(t.id, t.state);
    sync();
  } catch {
    // The next connection tries again.
  }
}

/** Start watching busy state once, only inside the Windows host program. */
export function startBusy() {
  if (started) return;
  if (!hasHost()) return;
  started = true;
  sync(); // a freshly loaded page is not busy
  onHello(() => void loadTransfers());
  void loadTransfers();
  onStream("job", (data) => {
    const t = (data as { transfer?: ServerTransfer }).transfer;
    if (!t) return;
    transfers.set(t.id, t.state);
    sync();
  });
  onStream("job_removed", (data) => {
    const id = String((data as { id?: string }).id ?? "").replace(/^transfer:/, "");
    if (transfers.delete(id)) sync();
  });
  setInterval(sync, 2000);
}
