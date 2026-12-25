// Icons (lucide, only the ones used are bundled). One place to pick an icon for a thing.
import {
  Activity,
  Archive,
  Boxes,
  Layers,
  ShieldCheck,
  FolderOpen,
  Download,
  HardDrive,
  KeyRound,
  Laptop,
  LayoutDashboard,
  Monitor,
  MonitorSmartphone,
  Plus,
  Router,
  Server,
  Settings,
  Shield,
  Smartphone,
  Tablet,
  Tv,
} from "lucide-preact";
import type { Device } from "./types";
import { isWindowsPc } from "./types";

export { Plus };

export const PLACE_ICONS = {
  "/": LayoutDashboard,
  "/apps": Boxes,
  "/updates/security": ShieldCheck,
  "/devices": MonitorSmartphone,
  "/devices/proxmox": Layers,
  "/updates": Download,
  "/network": Shield,
  "/files": FolderOpen,
  "/backups": Archive,
  "/passwords": KeyRound,
  "/activity": Activity,
  "/settings": Settings,
} as const;

const TYPE_ICONS: Record<string, typeof Server> = {
  phone: Smartphone,
  tablet: Tablet,
  laptop: Laptop,
  desktop: Monitor,
  server: Server,
  router: Router,
  tv: Tv,
};

/** A device's icon in a rounded tile, tinted by its state's tone. */
export function DeviceAvatar({ d, size = 20 }: { d: Device; size?: number }) {
  const Icon = d.this_server ? HardDrive : isWindowsPc(d) ? Monitor : TYPE_ICONS[d.type] ?? (d.managed ? Server : MonitorSmartphone);
  return (
    <span class={`avatar tone-${d.state.tone}`} aria-hidden="true">
      <Icon size={size} strokeWidth={1.75} />
    </span>
  );
}

/** The icon in front of a recent event, by what kind of thing happened. */
