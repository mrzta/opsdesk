// Small shared pieces for the desktop screens: state colours, device icons, error text.
import { HardDrive, Laptop, Monitor, MonitorSmartphone, Router, Server, Smartphone, Tablet, Tv } from "lucide-preact";
import { isWindowsPc, type Device, type Tone } from "../src/types";
import { failText } from "../src/crash";

export function toneClass(tone: Tone | undefined): "good" | "warn" | "bad" | "idle" {
  if (tone === "ok") return "good";
  if (tone === "warn") return "warn";
  if (tone === "bad") return "bad";
  return "idle";
}

const TYPE_ICONS = {
  phone: Smartphone,
  tablet: Tablet,
  laptop: Laptop,
  desktop: Monitor,
  server: Server,
  router: Router,
  tv: Tv,
};

const TYPE_NAMES: Record<string, string> = {
  phone: "Phone",
  tablet: "Tablet",
  laptop: "Laptop",
  desktop: "Desktop",
  server: "Server",
  router: "Router",
  tv: "TV",
};

export function DeviceIcon({ device, size = 18 }: { device: Device; size?: number }) {
  const Icon = device.this_server
    ? HardDrive
    : isWindowsPc(device)
      ? Monitor
      : TYPE_ICONS[device.type as keyof typeof TYPE_ICONS] ?? (device.managed ? Server : MonitorSmartphone);
  return <Icon size={size} strokeWidth={1.75} aria-hidden="true" />;
}

export function typeName(device: Device): string {
  if (isWindowsPc(device)) return "Windows PC";
  return TYPE_NAMES[device.type] ?? (device.kind === "server" ? "Server" : "Device");
}

export function errText(error: unknown): string {
  return failText(error);
}

/** A figure with its bar. `shown` replaces the percentage, for a value that is not one (load). */
export function Meter({ label, value, tone, shown }: { label: string; value: number | null; tone: Tone; shown?: string }) {
  const pct = value == null ? 0 : Math.max(0, Math.min(100, value));
  const text = shown ?? (value == null ? "No sample" : label === "Disk" ? `${Math.round(value)}% full` : `${Math.round(value)}%`);
  const warn = tone === "warn" || tone === "bad";
  return (
    <div class={`dk-meter${warn ? ` is-${tone}` : ""}`}>
      <div class="dk-mlabel">
        <span>{label}</span>
        <b>{text}</b>
      </div>
      <span class="dk-bar" role="img" aria-label={`${label}: ${text}`}>
        <svg viewBox="0 0 100 7" preserveAspectRatio="none" aria-hidden="true">
          <rect class="dk-fill" x="0" y="0" width={pct} height="7" />
        </svg>
      </span>
    </div>
  );
}
