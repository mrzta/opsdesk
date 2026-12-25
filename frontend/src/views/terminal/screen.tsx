// One terminal: xterm.js on the output stream of one session, keystrokes sent back in order.
import "./csp";
import "@xterm/xterm/css/xterm.css";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import { useEffect, useRef, useState } from "preact/hooks";
import { ApiFailure, call } from "../../api";
import { onSchemeChange } from "../../scheme";

const KEYS: [string, string][] = [["Esc", "\x1b"], ["Tab", "\t"], ["Ctrl+C", "\x03"], ["Ctrl+D", "\x04"], ["↑", "\x1b[A"], ["↓", "\x1b[B"], ["←", "\x1b[D"], ["→", "\x1b[C"]];
const LIMIT = 16_000; // characters per request: well under the server's 64 KB in any script

export default function Screen({ id, name, onEnd }: { id: string; name: string; onEnd: () => void }) {
  const box = useRef<HTMLDivElement>(null);
  const term = useRef<Terminal | null>(null);
  const refit = useRef(() => {});
  const send = useRef((_: string) => {});
  const ctrlRef = useRef(false);
  const [ctrl, setCtrl] = useState(false);
  const [note, setNote] = useState("Connecting…");

  function withCtrl(data: string): string {
    if (!ctrlRef.current) return data;
    ctrlRef.current = false;
    setCtrl(false);
    if (data.length !== 1) return data;
    const code = data.toUpperCase().charCodeAt(0);
    return code >= 64 && code <= 95 ? String.fromCharCode(code - 64) : data;
  }

  function toggleCtrl() {
    ctrlRef.current = !ctrlRef.current;
    setCtrl(ctrlRef.current);
    term.current?.focus();
  }

  function copySelection() {
    const text = term.current?.getSelection();
    if (!text) {
      setNote("Select text first.");
      return;
    }
    if (!navigator.clipboard) {
      setNote("Could not copy.");
      return;
    }
    navigator.clipboard.writeText(text).then(
      () => setNote("Copied."),
      () => setNote("Could not copy."),
    );
  }

  function pasteClipboard() {
    if (!navigator.clipboard?.readText) {
      setNote("Could not paste.");
      return;
    }
    navigator.clipboard.readText().then(
      (text) => {
        ctrlRef.current = false;
        setCtrl(false);
        term.current?.paste(text);
        setNote("");
      },
      () => setNote("Could not paste."),
    );
  }

  useEffect(() => {
    const css = getComputedStyle(document.documentElement);
    const colour = (name: string) => css.getPropertyValue(name).trim();
    const terminalTheme = () => {
      const now = getComputedStyle(document.documentElement);
      const value = (name: string) => now.getPropertyValue(name).trim();
      return { background: value("--bg"), foreground: value("--ink"), cursor: value("--ink"), selectionBackground: value("--line") };
    };
    const t = new Terminal({
      cursorBlink: false,
      fontFamily: colour("--mono") || "monospace",
      fontSize: 14,
      scrollback: 5000,
      theme: terminalTheme(),
    });
    const stopScheme = onSchemeChange(() => {
      t.options.theme = terminalTheme();
    });
    const fit = new FitAddon();
    t.loadAddon(fit);
    t.open(box.current!);
    term.current = t;
    t.focus();
    let over = false;
    let live = Infinity; // stream position where the replay of earlier output stops
    let shownTo = 0;

    // Keystrokes go one request at a time, so they arrive in order; what is typed meanwhile is joined.
    let waiting = "";
    let busy = false;
    const flush = async () => {
      if (busy || over) return;
      busy = true;
      while (waiting && !over) {
        const data = waiting.slice(0, LIMIT);
        waiting = waiting.slice(LIMIT);
        try {
          await call("terminal.type", { id, data });
          setNote("");
        } catch (e) {
          waiting = ""; // never replay keys late into a shell that has moved on
          setNote(e instanceof ApiFailure ? e.message : "Not sent: no connection to OpsDesk.");
        }
      }
      busy = false;
    };
    send.current = (s) => {
      waiting += s;
      void flush();
    };
    // Answers xterm gives to queries in replayed output would be typed into the shell: drop them.
    t.onData((s) => shownTo >= live && send.current(withCtrl(s)));

    let size = "";
    refit.current = () => {
      if (!box.current?.offsetWidth) return;
      fit.fit();
      const now = `${t.cols}x${t.rows}`;
      if (now === size || over) return;
      size = now;
      call("terminal.resize", { id, cols: t.cols, rows: t.rows }).catch(() => (size = ""));
    };
    let timer = 0;
    const watch = new ResizeObserver(() => {
      clearTimeout(timer);
      timer = window.setTimeout(() => refit.current(), 80);
    });
    watch.observe(box.current!);
    void document.fonts.ready.then(() => refit.current());

    const es = new EventSource(`/api/terminal/${encodeURIComponent(id)}`);
    const finish = (why: string) => {
      if (over) return;
      over = true;
      es.close();
      const safe = why.replace(/[\x00-\x1f\x7f-\x9f]/g, "");
      t.write(`\r\n\x1b[2m[${safe}]\x1b[0m\r\n`);
      t.options.disableStdin = true;
      setNote(safe);
      onEnd();
    };
    es.addEventListener("hello", (e) => {
      try {
        live = Math.max(shownTo, JSON.parse((e as MessageEvent).data).live);
        setNote("");
      } catch (err) {
        console.warn("terminal hello frame skipped", err);
      }
    });
    es.onmessage = (e) => {
      try {
        const at = Number(e.lastEventId);
        t.write(Uint8Array.from(atob(e.data), (c) => c.charCodeAt(0)), () => (shownTo = at));
      } catch (err) {
        console.warn("terminal output frame skipped", err);
      }
    };
    es.addEventListener("end", (e) => {
      try {
        const why = JSON.parse((e as MessageEvent).data).why;
        const safeWhy = String(why ?? "").replace(/[\x00-\x1f\x7f-\x9f]/g, "");
        finish(`Session ended${safeWhy && safeWhy !== "closed" ? `: ${safeWhy}` : ""}`);
      } catch (err) {
        console.warn("terminal end frame skipped", err);
        finish("Session ended");
      }
    });
    es.addEventListener("taken", () => {
      // Not ended: the shell runs on, in the tab that has it now.
      over = true;
      es.close();
      t.options.disableStdin = true;
      setNote("Open in another tab. Reload this page to use it here.");
    });
    es.onerror = () => (es.readyState === EventSource.CLOSED ? finish("Session ended") : setNote("Reconnecting…"));
    return () => {
      over = true;
      es.close();
      watch.disconnect();
      clearTimeout(timer);
      stopScheme();
      t.dispose();
    };
  }, [id]);

  return (
    <div class="tty" role="region" aria-label={`Terminal on ${name}`}>
      <div class="tty-box" ref={box} />
      <div class="tty-keys" role="group" aria-label="Terminal keys">
        <button type="button" aria-pressed={ctrl} onClick={toggleCtrl}>Ctrl</button>
        {KEYS.map(([label, s]) => (
          <button type="button" key={label} onClick={() => (send.current(withCtrl(s)), term.current?.focus())}>{label}</button>
        ))}
        <button type="button" onClick={copySelection}>Copy</button>
        <button type="button" onClick={pasteClipboard}>Paste</button>
      </div>
      <p class="tty-note" role="status">{note}</p>
    </div>
  );
}
