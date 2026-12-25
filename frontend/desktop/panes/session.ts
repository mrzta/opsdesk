// One shell on the server: opened, streamed, typed into and resized through terminal.* as on the website.
import type { Terminal } from "@xterm/xterm";
import { ApiFailure, call } from "../../src/api";

const LIMIT = 16_000; // characters per request, well under the server's limit

export type Heard = { ready: () => void; note: (text: string) => void; end: (why: string) => void };

const said = (e: unknown, otherwise: string) => (e instanceof ApiFailure ? e.message : otherwise);

export function startSession(t: Terminal, hostId: string, heard: Heard, transform?: (data: string) => string) {
  let id = "";
  let over = false;
  let es: EventSource | null = null;
  let live = Infinity; // stream position where the replay of earlier output stops
  let shownTo = 0;
  let waiting = "";
  let busy = false;
  let size = "";

  // The server also ends a shell nobody reads: a close that fails needs nothing more.
  const close = (sid: string) => void call("terminal.close", { id: sid }).catch(() => {});
  const finish = (why: string) => {
    if (over) return;
    over = true;
    es?.close();
    t.options.disableStdin = true;
    heard.end(why);
  };
  // Keys go one request at a time, so they arrive in order; what is typed meanwhile is joined.
  async function flush() {
    if (busy || over || !id) return;
    busy = true;
    while (waiting && !over) {
      const data = waiting.slice(0, LIMIT);
      waiting = waiting.slice(LIMIT);
      try {
        await call("terminal.type", { id, data });
        heard.note("");
      } catch (e) {
        waiting = ""; // never replay keys late into a shell that has moved on
        heard.note(said(e, "Not sent: no connection to OpsDesk."));
      }
    }
    busy = false;
  }
  function resize() {
    const now = `${t.cols}x${t.rows}`;
    if (now === size || over || !id) return;
    size = now;
    call("terminal.resize", { id, cols: t.cols, rows: t.rows }).catch(() => (size = ""));
  }
  // Answers xterm gives to queries in replayed output would be typed into the shell: drop them.
  const typed = t.onData((s) => {
    if (shownTo < live) return;
    waiting += transform ? transform(s) : s;
    void flush();
  });

  const asked = `${t.cols}x${t.rows}`;
  call<{ id: string }>("terminal.open", { host_id: hostId, cols: t.cols, rows: t.rows }).then(
    (s) => {
      if (over) return close(s.id); // the pane was closed while the server was opening it
      id = s.id;
      size = asked;
      resize();
      es = new EventSource(`/api/terminal/${encodeURIComponent(id)}`);
      es.addEventListener("hello", (e) => {
        try {
          live = Math.max(shownTo, JSON.parse((e as MessageEvent).data).live);
        } catch {
          heard.note("The server sent a bad message.");
          return;
        }
        heard.note("");
        heard.ready();
      });
      es.onmessage = (e) => {
        const at = Number(e.lastEventId);
        let bytes: Uint8Array;
        try {
          bytes = Uint8Array.from(atob(e.data), (c) => c.charCodeAt(0));
        } catch {
          heard.note("The server sent a bad message.");
          return;
        }
        t.write(bytes, () => (shownTo = at));
      };
      es.addEventListener("end", (e) => {
        let why = "";
        try {
          why = JSON.parse((e as MessageEvent).data).why;
        } catch {
          heard.note("The server sent a bad message.");
          finish("The session ended.");
          return;
        }
        finish(`The session ended${why && why !== "closed" ? `: ${why}` : "."}`);
      });
      // finish() also keeps closing this pane from ending a shell that is in use elsewhere.
      es.addEventListener("taken", () => finish("This session is now open in another window or tab."));
      es.onerror = () => (es!.readyState === EventSource.CLOSED ? finish("The session ended.") : heard.note("Reconnecting…"));
    },
    (e) => finish(said(e, "No connection to OpsDesk.")),
  );

  return {
    resize,
    stop() {
      const running = !over && id;
      over = true;
      es?.close();
      typed.dispose();
      if (running) close(id);
    },
  };
}
