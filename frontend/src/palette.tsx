// Command palette: Ctrl/⌘ + K (or "/" outside a field) to jump to any page, device or setting.
import { Search } from "lucide-preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { navigate } from "./router";
import { useDevices } from "./store";
import { usePveHosts } from "./views/proxmox/data";
import { askNow } from "./views/ask/bits";
import { CHOICES, type Choice } from "./views/network/domains/kinds";

type Entry = { label: string; hint: string; to: string; words: string; ask?: string; add?: Choice };

// What "Add" on Domains offers, in the same words; each opens that window at its step.
const ADDS: Entry[] = CHOICES.map((c) => ({ label: c.title, hint: c.says, to: "/network/domains", add: c.id, words: `${c.title} ${c.says} domain dns`.toLowerCase() }));

const PAGES: Entry[] = [
  ["Home", "Health and what needs attention", "/"],
  ["VPN", "Devices, DNS, domains", "/network"],
  ["Ask OpsDesk", "A question about your servers, and the morning summary", "/ask"],
  ["Docker", "Your stacks and the addresses they answer at", "/apps"],
  ["Devices", "Phones, laptops and servers", "/devices"],
  ["Add a device", "Create a VPN profile or add a server", "/add"],
  ["Updates", "Overview, schedule and history for every server", "/updates"],
  ["Security", "What to fix, safe fixes, weaknesses (CVEs) and blocked addresses", "/updates/security"],
  ["Update schedule", "When updates install, what and for which servers", "/updates/schedule"],
  ["Terminal", "A shell on a managed server, over SSH", "/terminal"],
  ["Home map", "Everything at home and on the VPN, and what is new there", "/devices/map"],
  ["VPN server settings", "WireGuard, port and profile", "/network/vpn"],
  ["DNS", "Ad blocking and private names", "/network/dns"],
  ["Domains", "Private and public domains, records and certificates", "/network/domains"],
  ["Online", "Put sites on the internet, public access and who can open them", "/network/domains/online"],
  ["Exit nodes", "Send a device's internet out through another server", "/network/vpn/exits"],
  ["LAN access", "Who can reach what", "/network/vpn/lan"],
  ["Uptime checks", "Uptime of the things you run, and a DNS test", "/apps"],
  ["Files", "Machines and cloud storage (S3)", "/files"],
  ["Backups", "Encrypted copies of stacks, folders and OpsDesk", "/backups"],
  ["Cloud storage (S3)", "Buckets and app keys", "/files/s3"],
  ["SFTP servers", "Files on machines and other servers", "/files/sftp"],
  ["Passwords", "The vault: passwords and other secrets", "/passwords"],
  ["Containers", "Docker logs, start, stop and restart", "/apps/containers"],
  ["Stacks", "Make or change a Compose stack", "/stacks"],
  ["Registries", "Docker Hub and private registries", "/apps/registries"],
  ["Proxmox", "Virtual machines, containers, storage and tasks", "/devices/proxmox"],
  ["Activity", "What happened and when", "/activity"],
  ["Logs", "Server and app log lines", "/activity/logs"],
  ["Settings", "Everything configurable", "/settings"],
  ["Alerts", "Where and when you are notified", "/settings/alerts"],
  ["Certificate", "HTTPS certificate", "/settings/certificate"],
  ["Integrations", "AI and other connections", "/settings/integrations"],
  ["Signing in", "Password, two-factor, passkeys and connected apps", "/settings/security"],
  ["OpsDesk version", "Running version and updates", "/settings/version"],
].map(([label, hint, to]) => ({ label, hint, to, words: `${label} ${hint}`.toLowerCase() }));

function score(e: Entry, terms: string[]): number {
  let s = 0;
  const label = e.label.toLowerCase();
  for (const t of terms) {
    if (!e.words.includes(t)) return -1;
    s += label.startsWith(t) ? 3 : label.includes(t) ? 2 : 1;
  }
  return s;
}

export function Palette({ open, onClose }: { open: boolean; onClose: () => void }) {
  return open ? <PaletteOpen onClose={onClose} /> : null;
}

function PaletteOpen({ onClose }: { onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const backdropDown = useRef(false);
  const [q, setQ] = useState("");
  const [at, setAt] = useState(0);
  const { devices } = useDevices();
  const { hosts: pveHosts } = usePveHosts();

  const entries = useMemo<Entry[]>(
    () => [
      ...PAGES.filter((p) => p.to !== "/devices/proxmox" || (pveHosts?.length ?? 0) > 0),
      ...ADDS,
      ...devices.map((d) => ({
        label: d.name,
        hint: `${d.kind === "server" ? "Server" : "Device"}${d.address ? ` · ${d.address}` : ""}`,
        to: `/devices/${encodeURIComponent(d.id)}`,
        words: `${d.name} ${d.address} ${d.type} device`.toLowerCase(),
      })),
    ],
    [devices, pveHosts],
  );

  const terms = q.toLowerCase().split(/\s+/).filter(Boolean);
  const found = (terms.length
    ? entries.map((e) => [e, score(e, terms)] as const).filter(([, s]) => s > 0).sort((a, b) => b[1] - a[1]).map(([e]) => e)
    : entries.slice(0, 9)
  ).slice(0, 9);
  // Anything typed can be a question too: last in the list, or all there is when no page matches.
  const results: Entry[] = q.trim().length > 2 ? [...found.slice(0, 8), { label: `Ask: ${q.trim()}`, hint: "OpsDesk looks it up", to: "/ask", words: "", ask: q.trim() }] : found;

  useEffect(() => {
    const d = dialog.current;
    if (!d) return;
    if (!d.open) d.showModal();
    return () => {
      if (d.open) d.close();
    };
  }, []);

  useEffect(() => setAt(0), [q]);

  function go(e: Entry | undefined) {
    if (!e) return;
    onClose();
    const step = e.add;
    if (step) void import("./views/network/domains/add-window").then((m) => m.openAdd(step));
    else if (e.ask) askNow(e.ask);
    else navigate(e.to);
  }

  function keys(e: KeyboardEvent) {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setAt((i) => (results.length ? Math.min(i + 1, results.length - 1) : 0));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setAt((i) => Math.max(i - 1, 0));
    } else if (e.key === "Enter") {
      e.preventDefault();
      go(results[at]);
    }
  }

  return (
    <dialog
      ref={dialog}
      class="palette"
      aria-label="Jump to"
      onClose={onClose}
      onPointerDown={(e) => { backdropDown.current = e.target === e.currentTarget; }}
      onClick={(e) => {
        const hit = backdropDown.current && e.target === e.currentTarget;
        backdropDown.current = false;
        if (hit) onClose();
      }}
    >
      <div class="palette-box" onKeyDown={keys}>
        <label class="palette-field">
          <Search size={18} aria-hidden="true" />
          <input
            type="text"
            role="combobox"
            aria-label="Jump to a page, or ask a question"
            aria-expanded="true"
            aria-controls="palette-list"
            aria-activedescendant={results[at] ? `pal-${at}` : undefined}
            placeholder="Jump to a page, or ask a question"
            autoComplete="off"
            spellcheck={false}
            value={q}
            onInput={(e) => setQ(e.currentTarget.value)}
          />
          <kbd>Esc</kbd>
        </label>
        <ul id="palette-list" role="listbox" aria-label="Results">
          {results.length === 0 && <li class="palette-none">Nothing matches “{q}”.</li>}
          {results.map((r, i) => (
            <li
              key={r.to + r.label}
              id={`pal-${i}`}
              role="option"
              aria-selected={i === at}
              class={i === at ? "on" : ""}
              onMouseMove={() => setAt(i)}
              onClick={() => go(r)}
            >
              <strong>{r.label}</strong>
              <span class="sub">{r.hint}</span>
            </li>
          ))}
        </ul>
      </div>
    </dialog>
  );
}

// Ctrl/⌘ + K toggles it; "/" opens it when you are not typing in a field.
export function usePaletteKey(toggle: () => void) {
  useEffect(() => {
    const on = (e: KeyboardEvent) => {
      if (location.pathname.includes("/terminal")) return;
      const openDialog = document.querySelector("dialog[open]");
      if (openDialog && !openDialog.classList.contains("palette")) return;
      const typing = /^(INPUT|TEXTAREA|SELECT)$/.test((e.target as HTMLElement)?.tagName) || (e.target as HTMLElement)?.isContentEditable;
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        toggle();
      } else if (e.key === "/" && !typing && !e.ctrlKey && !e.metaKey && !e.altKey) {
        e.preventDefault();
        toggle();
      }
    };
    addEventListener("keydown", on);
    return () => removeEventListener("keydown", on);
  }, [toggle]);
}
