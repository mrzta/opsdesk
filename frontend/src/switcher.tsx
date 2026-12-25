// A machine's name in its heading: press it for a searchable list of the others.
import { ChevronDown } from "lucide-preact";
import { useRef, useState } from "preact/hooks";
import { byGroup } from "./device-groups";
import { useDismiss } from "./dismiss";
import { useDevices } from "./store";
import type { Device } from "./types";
import "./switcher.css";

export function MachineSwitcher({ device, go }: { device: Device; go: (id: string) => void }) {
  const { devices } = useDevices();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [at, setAt] = useState(0);
  const box = useRef<HTMLSpanElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  useDismiss(box, open, () => setOpen(false));
  const want = query.trim().toLowerCase();
  const rows = devices.filter((d) => d.id !== device.id && (!want || `${d.name} ${d.vpn?.ip ?? ""} ${d.address}`.toLowerCase().includes(want))).sort(byGroup);
  const now = Math.min(at, Math.max(0, rows.length - 1));

  function close() {
    setOpen(false);
    button.current?.focus();
  }
  function pick(d: Device) {
    setOpen(false);
    go(d.id);
  }
  function keys(e: KeyboardEvent) {
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      close();
    } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const next = rows.length ? (now + (e.key === "ArrowDown" ? 1 : -1) + rows.length) % rows.length : 0;
      setAt(next);
      document.getElementById(`msw-${next}`)?.scrollIntoView({ block: "nearest" });
    } else if (e.key === "Enter" && rows[now]) {
      e.preventDefault();
      pick(rows[now]);
    }
  }

  return (
    <span class="msw" ref={box}>
      <button ref={button} type="button" class="msw-name" aria-haspopup="listbox" aria-expanded={open} title="Go to another machine" onClick={() => (setOpen(!open), setQuery(""), setAt(0))}>
        {device.name}
        <ChevronDown size={16} aria-hidden="true" />
      </button>
      {open && (
        <span class="msw-pop">
          <input
            type="text"
            autoComplete="off"
            role="combobox"
            aria-expanded="true"
            aria-controls="msw-list"
            aria-activedescendant={rows.length ? `msw-${now}` : undefined}
            aria-label="Find a machine"
            placeholder="Find a machine"
            ref={(el) => void (el && !el.dataset.seen && ((el.dataset.seen = "1"), el.focus()))}
            value={query}
            onInput={(e) => (setQuery(e.currentTarget.value), setAt(0))}
            onKeyDown={keys}
          />
          <span class="msw-list" id="msw-list" role="listbox" aria-label="Machines">
            {rows.map((d, i) => (
              <span key={d.id} id={`msw-${i}`} role="option" aria-selected={i === now} class="msw-row" onMouseEnter={() => setAt(i)} onClick={() => pick(d)}>
                <span>{d.name}</span>
                <small>{d.state.label}</small>
              </span>
            ))}
            {!rows.length && <span class="msw-row">No machine matches.</span>}
          </span>
        </span>
      )}
    </span>
  );
}
