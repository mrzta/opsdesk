import { useEffect, useRef, useState } from "preact/hooks";
import { read, session, type Session } from "../../../src/api";
import { load, loadAttention, loadNetwork, loadServices, loadAlerts, loadTimeline, useDevices, useNetwork } from "../../../src/store";
import { loadJobs as loadSettingsJobs, loadSettings, useSettings } from "../../../src/settings-store";
import type { Device } from "../../../src/types";
import { goBack } from "../../../src/router";
import { goHome, goMachine, openPage } from "../../nav";
import { canFiles } from "../../panes/files";
import { canTerminal } from "../../panes/terminal";
import { notConnected } from "../../panes/source";
import { askRestart } from "../../palette";
import { exitNote, fallbackNote, setExit, setFallback } from "../network/data";
import { ask } from "../../../src/modal";
import { copyText } from "../../../src/crash";
import { errText } from "../../pieces";
import "./shelltools.css";
import "../devices/phone-machines.css";

export type ShellMenuAt = { x: number; y: number };

type Links = {
  nodes: { name: string; exit: boolean; lost: boolean }[];
  exits: Record<string, string>;
  fallback: string[];
  devices: { name: string; full: boolean }[];
};

export function MachineMenu({
  device,
  at,
  onClose,
  onPage,
  extra = [],
}: {
  device: Device;
  at: ShellMenuAt;
  onClose: () => void;
  onPage?: boolean; // on the machine's own page, which has Restart beside the menu
  extra?: { label: string; run: () => void; disabled?: boolean }[];
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [links, setLinks] = useState<Links | null>(null);
  const [linksError, setLinksError] = useState("");
  const [busy, setBusy] = useState(false);
  const [exitError, setExitError] = useState<string | null>(null);
  const [said, setSaid] = useState("");

  useEffect(() => {
    void read<Links>("links.list").then(
      (r) => (setLinks(r), setLinksError("")),
      (e) => (setLinks(null), setLinksError(errText(e))),
    );
  }, [device.id]);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    el.style.left = `${Math.max(8, Math.min(at.x, innerWidth - el.offsetWidth - 8))}px`;
    el.style.top = `${Math.max(8, Math.min(at.y, innerHeight - el.offsetHeight - 8))}px`;
    el.focus();
  }, [at, links]);

  useEffect(() => {
    const close = () => onClose();
    addEventListener("resize", close);
    const outside = (event: MouseEvent) => {
      if (!ref.current?.contains(event.target as Node)) close();
    };
    addEventListener("mousedown", outside);
    return () => {
      removeEventListener("resize", close);
      removeEventListener("mousedown", outside);
    };
  }, [onClose]);

  function menuKeys(event: KeyboardEvent) {
    if (event.key === "Escape") {
      event.preventDefault();
      onClose();
      return;
    }
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp" && event.key !== "Enter") return;
    event.preventDefault();
    const buttons = [...(ref.current?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled), [role="menuitemradio"]:not(:disabled)') ?? [])];
    if (!buttons.length) return;
    const i = buttons.indexOf(document.activeElement as HTMLButtonElement);
    if (event.key === "Enter") {
      if (i >= 0) buttons[i].click();
      return;
    }
    const next = event.key === "ArrowDown"
      ? (i < 0 ? 0 : (i + 1) % buttons.length)
      : (i <= 0 ? buttons.length - 1 : i - 1);
    buttons[next].focus();
  }

  const address = device.vpn?.ip || device.address;
  const exits = links?.nodes.filter((n) => n.exit) ?? [];
  const vpnName = device.vpn?.name ?? ""; // the key: device.name may be a display name
  const canChooseExit = !!links?.devices.some((d) => d.name === vpnName) && (exits.length > 0 || !!links?.exits[vpnName]);
  const currentExit = links?.exits[vpnName] ?? "";
  const fallback = !!links?.fallback.includes(vpnName);

  async function chooseExit(node: string) {
    setBusy(true);
    setExitError(null);
    try {
      const r = await setExit(vpnName, node);
      setLinks(await read<Links>("links.list"));
      // The device needs its new config: stay open to say so.
      if (r.new_config) setSaid(exitNote(device.name, node, true));
      else onClose();
    } catch (error) {
      setExitError(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }

  async function chooseFallback(home: boolean) {
    if (!currentExit) return;
    setBusy(true);
    setExitError(null);
    try {
      await setFallback(vpnName, currentExit, home);
      setLinks(await read<Links>("links.list"));
      setSaid(fallbackNote(device.name, currentExit, home));
    } catch (error) {
      setExitError(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      ref={ref}
      class="sh-menu"
      role="menu"
      aria-label={`Actions for ${device.name}`}
      tabIndex={-1}
      onKeyDown={menuKeys}
      onContextMenu={(event) => event.preventDefault()}
    >
      <strong class="sh-menutitle">{device.name}</strong>
      {!onPage && <button type="button" role="menuitem" onClick={() => (onClose(), goMachine(device.id))}>Open</button>}
      {canFiles(device) && <button type="button" role="menuitem" onClick={() => (onClose(), goMachine(device.id, "files"))}>Files</button>}
      {canTerminal(device) && <button type="button" role="menuitem" onClick={() => (onClose(), goMachine(device.id, "terminal"))}>Terminal</button>}
      {!onPage && <button type="button" role="menuitem" onClick={() => (onClose(), openPage(`/updates?server=${encodeURIComponent(device.id)}`))}>Updates</button>}
      {!onPage && device.managed && device.host_id && !notConnected(device) && (
        <button type="button" role="menuitem" onClick={() => (onClose(), askRestart(device))}>Restart…</button>
      )}
      {address && (
        <button type="button" role="menuitem" onClick={() => (onClose(), void copyText(address))}>Copy address</button>
      )}
      {linksError && <p class="sh-menuerror" role="alert">{linksError}</p>}
      {extra.map((item) => (
        <button key={item.label} type="button" role="menuitem" disabled={item.disabled} onClick={() => (onClose(), item.run())}>{item.label}</button>
      ))}
      {exitError && <p class="sh-menuerror" role="alert">{exitError}</p>}
      {said && <p class="dk-ok" role="status">{said}</p>}
      {canChooseExit && (
        <>
          <hr />
          <span class="sh-menulabel">Exit node</span>
          <button type="button" role="menuitemradio" disabled={busy} aria-checked={!currentExit} onClick={() => void chooseExit("")}>No exit node</button>
          {exits.map((node) => (
            <button
              key={node.name}
              type="button"
              role="menuitemradio"
              disabled={busy}
              aria-checked={currentExit === node.name}
              onClick={() => void chooseExit(node.name)}
            >
              {node.name}{node.lost ? " (not answering)" : ""}
            </button>
          ))}
          {currentExit && (
            <>
              <hr />
              <span class="sh-menulabel">If {currentExit} stops</span>
              <button type="button" role="menuitemradio" disabled={busy} aria-checked={!fallback} onClick={() => void chooseFallback(false)}>Block internet</button>
              <button type="button" role="menuitemradio" disabled={busy} aria-checked={fallback} onClick={() => void chooseFallback(true)}>Use this server</button>
            </>
          )}
        </>
      )}
    </div>
  );
}

export function ShortcutHelp({ close }: { close?: () => void } = {}) {
  const rows = [
    ["Ctrl 1", "Home"],
    ["Ctrl 2", "VPN"],
    ["Ctrl 3", "Devices"],
    ["Ctrl 4", "Docker"],
    ["Ctrl 5", "Updates"],
    ["Ctrl 6", "Security"],
    ["Ctrl 7", "Files"],
    ["Ctrl 8", "Passwords"],
    ["Ctrl 9", "Activity"],
    ["Alt Left", "Back"],
    ["Alt Right", "Forward"],
    ["F5", "Reload data"],
    ["Ctrl ,", "Settings"],
    ["F1", "Shortcut help"],
  ];
  return (
    <div class="sh-help">
      <dl>
        {rows.map(([keys, label]) => (
          <div key={keys}><dt><kbd>{keys}</kbd></dt><dd>{label}</dd></div>
        ))}
      </dl>
      {close && <div class="sh-actions"><button type="button" onClick={close}>Close</button></div>}
    </div>
  );
}

function typingTarget(target: EventTarget | null): boolean {
  const el = target as HTMLElement | null;
  return !!el && (
    /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName) ||
    !!el.isContentEditable ||
    !!el.closest(".pp-tty, [role='textbox']")
  );
}

export function useShortcuts() {
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (typingTarget(event.target) || document.querySelector("dialog[open]")) return;
      if (event.key === "F1") {
        event.preventDefault();
        void ask("Keyboard shortcuts", (close) => <ShortcutHelp close={() => close()} />);
        return;
      }
      if ((event.ctrlKey || event.metaKey) && /^Digit[1-9]$/.test(event.code)) {
        event.preventDefault();
        const places = ["/network", "/devices", "/apps", "/updates", "/updates/security", "/files", "/passwords", "/activity"];
        const n = Number(event.code.slice(-1));
        if (n === 1) goHome();
        else openPage(places[n - 2]);
        return;
      }
      if ((event.ctrlKey || event.metaKey) && event.key === ",") {
        event.preventDefault();
        openPage("/settings");
      } else if (event.altKey && event.key === "ArrowLeft") {
        event.preventDefault();
        goBack();
      } else if (event.altKey && event.key === "ArrowRight") {
        event.preventDefault();
        history.forward();
      } else if (event.key === "F5") {
        event.preventDefault();
        void load();
        void loadAttention();
        void loadNetwork();
        void loadServices();
        void loadAlerts();
        void loadTimeline();
        void loadSettings();
        void loadSettingsJobs();
      }
    };
    addEventListener("keydown", onKey);
    return () => removeEventListener("keydown", onKey);
  }, []);
}

export function StatusBar({ onNavigate }: { onNavigate?: (event: Event, path: string) => void } = {}) {
  const { streamState } = useDevices();
  const { network } = useNetwork();
  const { jobs } = useSettings();
  const [me, setMe] = useState<Session | null>(null);
  const [lost, setLost] = useState(false);
  const [back, setBack] = useState(false);

  useEffect(() => {
    let live = true;
    void session().then((s) => live && setMe(s), () => live && setMe(null));
    void loadNetwork();
    return () => { live = false; };
  }, []);

  useEffect(() => {
    if (streamState === "retrying") {
      setLost(true);
      setBack(false);
    } else if (streamState === "live" && lost) {
      setLost(false);
      setBack(true);
      const timer = setTimeout(() => setBack(false), 5000);
      return () => clearTimeout(timer);
    }
  }, [streamState, lost]);

  const running = jobs.filter((job) => job.state === "running").length;
  const vpn = network?.vpn ? `VPN: ${network.vpn.state.label.toLowerCase()}` : "";
  const connection = lost ? "Connection lost" : back ? "Connection back" : streamState === "connecting" ? "Connecting" : "Live";
  return (
    <>
      <div class="sh-tools" aria-label="Phone tools">
        <a href="/app/terminal" onClick={onNavigate ? (e) => onNavigate(e, "/terminal") : undefined}>Terminal</a>
        <button type="button" onClick={() => void ask("Keyboard shortcuts", (close) => <ShortcutHelp close={() => close()} />)}>Keyboard shortcuts</button>
      </div>
      <footer class="sh-status" aria-label="Status">
        <span>{vpn}</span>
        {me?.user && me.user !== "internal" && <span>Signed in as {me.user}</span>}
        <span class={lost ? "sh-status-bad" : ""} role="status">{connection}</span>
        <span>{running} {running === 1 ? "job" : "jobs"} running</span>
      </footer>
    </>
  );
}
