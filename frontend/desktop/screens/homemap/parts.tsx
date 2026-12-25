// Small pieces of the home map: the icon for what a device is, and the line under an action.
import { Gamepad2, HardDrive, Laptop, Lightbulb, Monitor, MonitorSmartphone, Printer, Router, Server, Smartphone, Speaker, Tablet, Tv, Video } from "lucide-preact";
import type { Act } from "./data";

const ICONS: Record<string, typeof Server> = {
  phone: Smartphone, tablet: Tablet, laptop: Laptop, desktop: Monitor, server: Server, router: Router, tv: Tv,
  printer: Printer, camera: Video, speaker: Speaker, console: Gamepad2, smart: Lightbulb,
};

export function TypeIcon({ type, role, size = 16 }: { type: string; role?: string; size?: number }) {
  const Icon = role === "opsdesk" ? HardDrive : ICONS[type] ?? MonitorSmartphone;
  return <Icon size={size} strokeWidth={1.75} aria-hidden="true" />;
}

export function ActStatus({ act }: { act: Act }) {
  return (
    <>
      {act.error && <p class="mp-err" role="alert">{act.error}</p>}
      {act.note && <p class="mp-ok" role="status">{act.note}</p>}
    </>
  );
}
