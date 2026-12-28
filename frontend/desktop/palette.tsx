import { Search, X } from "lucide-preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { call } from "../src/api";
import { ask } from "../src/modal";
import { useDevices } from "../src/store";
import { isWindowsPc, type Device } from "../src/types";
import { confirmed } from "../src/confirm-you";
import { goHome, goMachine, openPage } from "./nav";
import { openPcSection, openVpnSection, useHost } from "./bridge";
import { canFiles } from "./panes/files";
import { notConnected } from "./panes/source";
import { canTerminal } from "./panes/terminal";
import { failText } from "../src/crash";
import { CHOICES } from "../src/views/network/domains/kinds";

type Entry = {
  label: string;
  hint: string;
  words: string;
  run: () => void;
};

const PAGES: { label: string; hint: string; path: string }[] = [
  { label: "VPN", hint: "Devices, DNS, domains and LAN access", path: "/network" },
  { label: "Proxmox", hint: "Virtual machines, containers, storage and tasks", path: "/devices/proxmox" },
  { label: "Docker", hint: "Stacks, containers, registries and address checks", path: "/apps" },
  { label: "Updates", hint: "Updates, schedule and history", path: "/updates" },
  { label: "Security", hint: "What to fix, weaknesses and blocked addresses", path: "/updates/security" },
  { label: "Passwords", hint: "The vault", path: "/passwords" },
  { label: "Devices", hint: "Phones, laptops and servers", path: "/devices" },
  { label: "Files", hint: "Machines and cloud storage (S3)", path: "/files" },
  { label: "Backups", hint: "Encrypted copies of stacks, folders and OpsDesk", path: "/backups" },
  { label: "Activity", hint: "What happened and when", path: "/activity" },
  { label: "Logs", hint: "Server and app log lines", path: "/activity/logs" },
  { label: "Settings", hint: "Alerts, signing in and integrations", path: "/settings" },
];

function score(entry: Entry, terms: string[]): number {
  const text = entry.words.toLowerCase();
  let score = 0;
  for (const term of terms) {
    if (!text.includes(term)) return -1;
    if (entry.label.toLowerCase().startsWith(term)) score += 3;
    else if (entry.label.toLowerCase().includes(term)) score += 2;
    else score += 1;
  }
  return score;
}

const errorText = failText;

function Restart({ device, close }: { device: Device; close: (ok?: boolean) => void }) {
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const pc = isWindowsPc(device);

  async function restart(event: Event) {
    event.preventDefault();
    setBusy(true);
    setError("");
    const input = { host_id: device.host_id, confirm: device.host_name };
    try {
      await confirmed(() => (pc ? call("agent.restart", { ...input, delay: 60 }) : call("patching.reboot_now", input)));
      close(true);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form class="cp-form" onSubmit={restart}>
      <p>{pc ? `Whoever uses ${device.name} gets 60 seconds' notice.` : `Every service and container on ${device.name} stops while it restarts.`}{device.this_server && " OpsDesk runs on this server: OpsDesk and the VPN are away until it is up."}</p>
      <label>
        <span>Type <strong>{device.name}</strong> to confirm</span>
        <input value={name} onInput={(e) => setName(e.currentTarget.value)} autoComplete="off" required />
      </label>
      {error && <p class="cp-error" role="alert">{error}</p>}
      <div class="cp-actions">
        <button type="submit" class="primary" disabled={busy || name !== device.name}>{busy ? "Working..." : "Restart"}</button>
        <button type="button" disabled={busy} onClick={() => close()}>Cancel</button>
      </div>
    </form>
  );
}

/** Ask, then restart; the machine page uses it too. */
export function askRestart(device: Device) {
  void ask<boolean>(`Restart ${device.name}?`, (close) => <Restart device={device} close={close} />);
}

export function Palette({ open, onClose }: { open: boolean; onClose: () => void }) {
  return open ? <PaletteOpen onClose={onClose} /> : null;
}

function PaletteOpen({ onClose }: { onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const before = useRef<HTMLElement | null>(null);
  const backdropDown = useRef(false);
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const { devices, loaded, error } = useDevices();
  const host = useHost();

  const entries = useMemo<(Entry & { id: string })[]>(() => {
    const machineEntries: (Entry & { id: string })[] = [];
    for (const device of devices) {
      machineEntries.push({
        id: `m:${device.id}`,
        label: device.name,
        hint: device.kind === "server" ? "Machine" : "Device",
        words: `${device.name} machine server device ${device.address} ${device.type}`,
        run: () => goMachine(device.id),
      });
      if (canFiles(device)) {
        machineEntries.push({
          id: `f:${device.id}`,
          label: `Open files · ${device.name}`,
          hint: "Machine",
          words: `files ${device.name} machine`,
          run: () => goMachine(device.id, "files"),
        });
      }
      if (canTerminal(device)) {
        machineEntries.push({
          id: `t:${device.id}`,
          label: `Open a terminal · ${device.name}`,
          hint: "Machine",
          words: `terminal shell ${device.name} machine`,
          run: () => goMachine(device.id, "terminal"),
        });
      }
      if (device.managed && device.host_id && !notConnected(device)) {
        machineEntries.push({
          id: `r:${device.id}`,
          label: `Restart ${device.name}`,
          hint: "Machine",
          words: `restart ${device.name} machine`,
          run: () => askRestart(device),
        });
      }
    }
    const pcEntries: (Entry & { id: string })[] = host.vpn ? [
      {
        id: "host:vpn",
        label: host.kind === "phone" ? "This phone's VPN" : "This PC's VPN",
        hint: host.kind === "phone" ? "This phone" : "This PC",
        words: host.kind === "phone" ? "this phone vpn connect protection exit" : "this pc vpn connect protection exit",
        run: openVpnSection,
      },
      {
        id: "host:settings",
        label: host.kind === "phone" ? "This phone settings" : "This PC settings",
        hint: host.kind === "phone" ? "This phone" : "This PC",
        words: host.kind === "phone" ? "this phone settings alerts access" : "this pc settings start with windows alerts access",
        run: openPcSection,
      },
    ] : [];
    return [
      {
        id: "page:home",
        label: "Home",
        hint: "Overview and what needs you",
        words: "home overview",
        run: goHome,
      },
      ...PAGES.map((page) => ({
        id: `page:${page.path}`,
        label: page.label,
        hint: page.hint,
        words: `${page.label} ${page.hint}`,
        run: () => openPage(page.path),
      })),
      // What "Add" on Domains offers, in the same words.
      ...CHOICES.map((c) => ({
        id: `add:${c.id}`,
        label: c.title,
        hint: c.says,
        words: `${c.title} ${c.says} domain dns`,
        run: () => void import("../src/views/network/domains/add-window").then((m) => m.openAdd(c.id)),
      })),
      ...pcEntries,
      ...machineEntries,
    ];
  }, [devices, host.vpn, host.kind]);

  const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
  const results = useMemo(() => {
    if (!terms.length) return entries.slice(0, 8);
    return entries
      .map((entry) => [entry, score(entry, terms)] as const)
      .filter(([, value]) => value >= 0)
      .sort((a, b) => b[1] - a[1])
      .map(([entry]) => entry)
      .slice(0, 8);
  }, [entries, query]);

  useEffect(() => setActive(0), [query]);

  useEffect(() => {
    const dialogElement = dialog.current;
    if (!dialogElement) return;
    before.current = document.activeElement as HTMLElement | null;
    if (!dialogElement.open) {
      dialogElement.showModal();
      input.current?.focus();
    }
    return () => {
      if (dialogElement.open) dialogElement.close();
    };
  }, []);

  function close() {
    if (dialog.current?.open) {
      dialog.current.close();
      return;
    }
    onClose();
  }

  function run(entry: Entry | undefined) {
    if (!entry) return;
    close();
    entry.run();
  }

  function keys(event: KeyboardEvent) {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setActive((index) => (results.length ? Math.min(index + 1, results.length - 1) : 0));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setActive((index) => Math.max(index - 1, 0));
    } else if (event.key === "Enter") {
      event.preventDefault();
      run(results[active]);
    }
  }

  return (
    <dialog
      ref={dialog}
      class="cp-dialog"
      aria-label="Search or do something"
      onCancel={(event) => { event.preventDefault(); close(); }}
      onClose={() => { onClose(); before.current?.focus?.({ preventScroll: true }); }}
      onPointerDown={(event) => { backdropDown.current = event.target === event.currentTarget; }}
      onClick={(event) => {
        const hit = backdropDown.current && event.target === event.currentTarget;
        backdropDown.current = false;
        if (hit) close();
      }}
    >
      <div class="cp-box" onKeyDown={keys}>
        <label class="cp-field">
          <Search size={20} aria-hidden="true" />
          <input
            ref={input}
            role="combobox"
            aria-label="Search or do something"
            aria-expanded="true"
            aria-controls="cp-list"
            aria-activedescendant={results[active] ? `cp-${active}` : undefined}
            placeholder="Search or do something"
            autoComplete="off"
            spellcheck={false}
            value={query}
            onInput={(event) => setQuery(event.currentTarget.value)}
          />
          <kbd>Esc</kbd>
        </label>
        <button type="button" class="cp-close" aria-label="Close" onClick={() => close()}>
          <X size={20} aria-hidden="true" />
        </button>
        <ul id="cp-list" role="listbox" aria-label="Results">
          {!loaded && !error && <li class="cp-state" role="status">Loading...</li>}
          {error && <li class="cp-state cp-error" role="alert">{error}</li>}
          {loaded && results.length === 0 && <li class="cp-state">Nothing matches "{query}".</li>}
          {results.map((entry, index) => (
            <li
              key={entry.id}
              id={`cp-${index}`}
              role="option"
              aria-selected={index === active}
              class={index === active ? "on" : ""}
              onMouseMove={() => setActive(index)}
              onClick={() => run(entry)}
            >
              <strong>{entry.label}</strong>
              <span>{entry.hint}</span>
            </li>
          ))}
        </ul>
      </div>
    </dialog>
  );
}

/** Ctrl/Command+K opens and closes the palette and stops the browser shortcut. */
export function usePaletteKey(toggle: () => void) {
  useEffect(() => {
    const on = (event: KeyboardEvent) => {
      if (location.pathname.includes("/terminal")) return;
      const openDialog = document.querySelector("dialog[open]");
      if (openDialog && !openDialog.classList.contains("cp-dialog")) return;
      const target = event.target as HTMLElement | null;
      const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(target?.tagName || "") || !!target?.isContentEditable;
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        toggle();
      } else if (event.key === "/" && !typing && !event.ctrlKey && !event.metaKey && !event.altKey) {
        event.preventDefault();
        toggle();
      }
    };
    addEventListener("keydown", on);
    return () => removeEventListener("keydown", on);
  }, [toggle]);
}
