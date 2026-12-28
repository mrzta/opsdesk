// xterm.js in the pane: it follows the pane's size, and copies and pastes.
import "../../src/views/terminal/csp";
import "@xterm/xterm/css/xterm.css";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import { useEffect, useRef, useState } from "preact/hooks";
import { startSession } from "./session";
import { onSchemeChange } from "../../src/scheme";
import "./terminal.css";

type Props = { hostId: string; name: string; onState: (state: string) => void; onAgain: () => void };

export function Screen({ hostId, name, onState, onAgain }: Props) {
  const box = useRef<HTMLDivElement>(null);
  const terminal = useRef<Terminal | null>(null);
  const [ctrl, setCtrl] = useState(false);
  const [hasSelection, setHasSelection] = useState(false);
  const ctrlRef = useRef(false);
  const copyRef = useRef<(announce?: boolean) => boolean>(() => false);
  const pasteRef = useRef<() => void>(() => {});
  const [note, setNote] = useState("Connecting…");
  const [ended, setEnded] = useState("");

  useEffect(() => {
    const el = box.current!;
    const terminalTheme = () => {
      const now = getComputedStyle(document.documentElement);
      const value = (name: string) => now.getPropertyValue(name).trim();
      return { background: value("--back"), foreground: value("--text"), cursor: value("--text"), selectionBackground: value("--line") };
    };
    const touch = typeof matchMedia === "function" && matchMedia("(hover: none)").matches;
    const t = new Terminal({
      cursorBlink: false,
      fontFamily: '"Cascadia Mono", Consolas, "DejaVu Sans Mono", monospace',
      fontSize: 13,
      scrollback: 5000,
      rightClickSelectsWord: touch, // a long press selects a word on a phone; a mouse still pastes when nothing is selected
      theme: terminalTheme(),
    });
    const stopScheme = onSchemeChange(() => {
      t.options.theme = terminalTheme();
    });
    const fit = new FitAddon();
    t.loadAddon(fit);
    t.open(el);
    terminal.current = t;
    fit.fit();
    onState("connecting");
    const session = startSession(
      t,
      hostId,
      {
        ready: () => onState("signed in"),
        note: setNote,
        end: (why) => (onState("ended"), setNote(""), setEnded(why)),
      },
      (data) => {
        if (!ctrlRef.current) return data;
        ctrlRef.current = false;
        setCtrl(false);
        if (data.length !== 1) return data;
        const code = data.toUpperCase().charCodeAt(0);
        return code >= 64 && code <= 95 ? String.fromCharCode(code - 64) : data;
      },
    );
    t.focus();

    const copy = (announce = true) => {
      const text = t.getSelection();
      if (!text) {
        if (announce) setNote("Nothing is selected. Use Select all first.");
        return false;
      }
      const write = navigator.clipboard?.writeText?.(text);
      if (!write) {
        setNote("Could not copy. Try Ctrl Insert.");
        return false;
      }
      write.then(
        () => announce && setNote("Copied."),
        () => setNote("Could not copy. Try Ctrl Insert."),
      );
      return true;
    };
    const paste = () => {
      const read = navigator.clipboard?.readText?.();
      if (!read) {
        setNote("Could not paste. Try Ctrl V.");
        return;
      }
      read.then((text) => (t.paste(text), touch && t.focus()), () => setNote("Could not paste. Try Ctrl V."));
    };
    copyRef.current = copy;
    pasteRef.current = paste;
    const stopSel = t.onSelectionChange(() => setHasSelection(t.hasSelection()));
    t.attachCustomKeyEventHandler((e) => {
      if (!e.ctrlKey || !e.shiftKey) return true;
      if (e.code === "Tab") return false; // leaves the terminal by keyboard
      if (e.code !== "KeyC" && e.code !== "KeyV") return true;
      e.preventDefault(); // or the browser pastes a second time
      if (e.type === "keydown") {
        if (e.code === "KeyC") copy(false);
        else void paste();
      }
      return false;
    });
    // Right button, as in Windows Terminal: copy what is selected, otherwise paste.
    const menu = (e: MouseEvent) => {
      e.preventDefault();
      if (copy(false)) t.clearSelection();
      else paste();
    };
    el.addEventListener("contextmenu", menu);

    let timer = 0;
    const refit = () => {
      if (!el.isConnected || !el.offsetWidth || !el.offsetHeight) return;
      fit.fit();
      session.resize();
    };
    const later = () => {
      clearTimeout(timer);
      timer = window.setTimeout(refit, 80);
    };
    const watch = new ResizeObserver(later);
    watch.observe(el);
    // The pane follows the visual viewport while the keyboard is open, and refits after turning or returning.
    const pane = el.closest(".pp") as HTMLElement | null;
    const vv = window.visualViewport;
    const viewport = () => {
      if (pane && vv) pane.style.setProperty("--pp-vh", `${Math.round(vv.height)}px`);
      later();
    };
    const visible = () => document.visibilityState === "visible" && later();
    vv?.addEventListener("resize", viewport);
    addEventListener("orientationchange", later);
    addEventListener("focus", later);
    addEventListener("pageshow", later);
    document.addEventListener("visibilitychange", visible);
    viewport();
    void document.fonts.ready.then(refit);

    return () => {
      terminal.current = null;
      copyRef.current = () => false;
      pasteRef.current = () => {};
      stopSel.dispose();
      session.stop();
      watch.disconnect();
      clearTimeout(timer);
      vv?.removeEventListener("resize", viewport);
      removeEventListener("orientationchange", later);
      removeEventListener("focus", later);
      removeEventListener("pageshow", later);
      document.removeEventListener("visibilitychange", visible);
      pane?.style.removeProperty("--pp-vh");
      stopScheme();
      el.removeEventListener("contextmenu", menu);
      t.dispose();
    };
  }, [hostId]);

  function sendKey(key: "Esc" | "Tab" | "ArrowLeft" | "ArrowDown" | "ArrowUp" | "ArrowRight") {
    const t = terminal.current;
    if (!t) return;
    const application = t.modes.applicationCursorKeysMode;
    const sequences = {
      Esc: "\x1b",
      Tab: "\t",
      ArrowLeft: application ? "\x1bOD" : "\x1b[D",
      ArrowDown: application ? "\x1bOB" : "\x1b[B",
      ArrowUp: application ? "\x1bOA" : "\x1b[A",
      ArrowRight: application ? "\x1bOC" : "\x1b[C",
    };
    t.input(sequences[key], true);
    t.focus();
  }

  function selectAll() {
    const t = terminal.current;
    if (!t) return;
    t.selectAll();
    setHasSelection(t.hasSelection());
  }

  function sendCtrl() {
    setCtrl((on) => {
      ctrlRef.current = !on;
      return !on;
    });
    terminal.current?.focus();
  }

  return (
    <>
      <div class="pp-tty" role="group" aria-label={`Terminal on ${name}. Ctrl Shift C copies, Ctrl Shift V pastes, Ctrl Shift Tab leaves.`}>
        <div ref={box} />
      </div>
      <div class="pp-keyboard" role="toolbar" aria-label="Terminal keys">
        <button type="button" onClick={() => sendKey("Esc")}>Esc</button>
        <button type="button" onClick={() => sendKey("Tab")}>Tab</button>
        <button type="button" class={ctrl ? "on" : ""} aria-pressed={ctrl} onClick={sendCtrl}>Ctrl</button>
        <button type="button" aria-label="Left" onClick={() => sendKey("ArrowLeft")}>←</button>
        <button type="button" aria-label="Down" onClick={() => sendKey("ArrowDown")}>↓</button>
        <button type="button" aria-label="Up" onClick={() => sendKey("ArrowUp")}>↑</button>
        <button type="button" aria-label="Right" onClick={() => sendKey("ArrowRight")}>→</button>
        <button type="button" onClick={selectAll}>Select all</button>
        <button type="button" disabled={!hasSelection} onClick={() => copyRef.current()}>Copy</button>
        <button type="button" onClick={() => pasteRef.current()}>Paste</button>
      </div>
      {note && <p class="pp-note" role="status">{note}</p>}
      {ended && (
        <div class="pp-ended" role="status">
          <span>{ended}</span>
          <button type="button" class="primary" autoFocus onClick={onAgain}>Open again</button>
        </div>
      )}
    </>
  );
}
