import { useEffect, useRef, useState } from "preact/hooks";
import { Smartphone, Laptop, Server, HardDrive, MoreHorizontal } from "lucide-preact";
import { useDevices } from "../../../src/store";
import { ClientFlow, ServerFlow, SelfFlow, OtherFlow } from "./flows";
import { PageHead } from "../../../src/page-head";
import "./add.css";
import "../devices/phone-machines.css";

type Kind = "phone" | "pc" | "server" | "self" | "other";

const CHOICES: { key: Kind; label: string; icon: typeof Smartphone }[] = [
  { key: "phone", label: "Phone", icon: Smartphone },
  { key: "pc", label: "PC", icon: Laptop },
  { key: "server", label: "Server", icon: Server },
  { key: "self", label: "This server", icon: HardDrive },
  { key: "other", label: "Something else", icon: MoreHorizontal },
];

export function Screen() {
  const initial = new URLSearchParams(location.search).has("self") ? "self" : null;
  const [kind, setKind] = useState<Kind | null>(initial);
  const list = useRef<HTMLDivElement>(null);
  const { devices } = useDevices();
  const canSelf = devices.some((d) => d.this_server && d.host_id === "local");

  useEffect(() => {
    if (!kind) list.current?.querySelector<HTMLButtonElement>("button")?.focus();
  }, []);

  function choose(next: Kind) {
    setKind(next);
  }

  function keys(e: KeyboardEvent) {
    const items = [...(list.current?.querySelectorAll<HTMLButtonElement>("[data-kind]") ?? [])];
    const at = items.indexOf(document.activeElement as HTMLButtonElement);
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const next = (at + (e.key === "ArrowDown" ? 1 : -1) + items.length) % items.length;
      items[next]?.focus();
    }
  }

  const choices = CHOICES.filter((choice) => choice.key !== "self" || canSelf);
  return (
    <>
      <PageHead
        title="Add a device"
        status={kind ? (CHOICES.find((choice) => choice.key === kind)?.label ?? "Choose what to add") : "Choose what to add"}
        actions={kind ? <button type="button" class="dk-link" onClick={() => setKind(null)}>All choices</button> : undefined}
      />
      <div class="ad-page ph-split">
      <div class="ad-shell">
        <div class="ad-list" ref={list} role="listbox" aria-label="What are you adding" onKeyDown={keys}>
          {choices.map(({ key, label, icon: Icon }) => (
            <button
              type="button"
              role="option"
              data-kind={key}
              class={`ad-choice${kind === key ? " on" : ""}`}
              aria-selected={kind === key}
              onClick={() => choose(key)}
            >
              <Icon size={18} strokeWidth={1.75} aria-hidden="true" />
              <span>{label}</span>
            </button>
          ))}
        </div>
        <section class="ad-detail" aria-live="polite">
          {kind === "phone" && <ClientFlow kind="phone" />}
          {kind === "pc" && <ClientFlow kind="pc" />}
          {kind === "server" && <ServerFlow />}
          {kind === "self" && <SelfFlow />}
          {kind === "other" && <OtherFlow />}
        </section>
      </div>
    </div>
    </>
  );
}
