// The header both panes share: icon, name, where, close.
import { X } from "lucide-preact";
import type { ComponentChildren } from "preact";
import "./panes.css";

export function PaneHead({ icon, name, where, onClose }: { icon: ComponentChildren; name: string; where: string; onClose: () => void }) {
  return (
    <header class="pp-head">
      {icon}
      <h3>{name}</h3>
      <small title={where}>{where}</small>
      <button type="button" class="plain" aria-label={`Close ${name.toLowerCase()}`} title="Close" onClick={onClose}>
        <X size={15} aria-hidden="true" />
      </button>
    </header>
  );
}
