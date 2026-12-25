// The guest row menu: the same actions, in the same order, for the tree, the table and the guest header.
import { call } from "../../api";
import { guestPath, show, type GuestRef } from "./data";
import type { MenuItem } from "./menu";
import { openCloudinit } from "./cloudinit";
import { openConvert } from "./convert";
import { openBackupNow, openClone, openSnapshot } from "./guest-forms";
import { openMigrate } from "./migrate";
import { openDelete, openPower } from "./power";

export function guestMenuItems(
  g: GuestRef,
  onSimple: (fn: () => Promise<unknown>, note: string) => void,
  onDone: () => void,
  header = false,
  busy = false,
): MenuItem[] {
  const items: MenuItem[] = [];
  const run = (action: string) => call("proxmox.power", { host_id: g.hostId, node: g.node, kind: g.kind, vmid: g.vmid, action });
  if (!header) items.push({ label: "Open", run: () => show(guestPath(g.hostId, g.kind, g.vmid, "", g.keepHost)) });
  if (g.status === "stopped") {
    if (!header) items.push({ label: "Start", off: busy, run: () => onSimple(() => run("start"), `Starting ${g.name}.`) });
  } else if (g.status === "running") {
    if (!header) {
      items.push({ label: "Shut down", run: () => openPower(g, "shutdown", onDone) });
      items.push({ label: "Restart", run: () => openPower(g, "reboot", onDone) });
    }
    if (g.kind === "qemu" && !g.thisServer) items.push({ label: "Pause", run: () => openPower(g, "suspend", onDone) });
    items.push({ label: "Force stop", run: () => openPower(g, "stop", onDone), danger: true });
    if (g.kind === "qemu" && !g.thisServer) items.push({ label: "Force reset", run: () => openPower(g, "reset", onDone), danger: true });
  } else if (g.status === "suspended") {
    if (!header) {
      if (g.thisServer) items.push({ label: "Resume", run: () => openPower(g, "resume", onDone) });
      else items.push({ label: "Resume", off: busy, run: () => onSimple(() => run("resume"), `Resuming ${g.name}.`) });
    }
    items.push({ label: "Force stop", run: () => openPower(g, "stop", onDone), danger: true });
  }
  if (items.length) items.push(null);
  items.push({ label: "Take snapshot", run: () => openSnapshot(g, onDone) });
  items.push({ label: "Back up now", run: () => openBackupNow(g, onDone) });
  items.push({ label: "Copy", run: () => openClone(g, onDone) });
  if (!g.thisServer) {
    items.push({ label: "Move to another server", run: () => openMigrate(g, onDone) });
    items.push({ label: "Make it a template", run: () => openConvert(g, onDone) });
  }
  if (g.kind === "qemu") items.push({ label: "Regenerate cloud-init", run: () => openCloudinit(g, onDone) });
  if (!g.thisServer) items.push({ label: "Delete", run: () => openDelete(g, onDone), danger: true });
  return items;
}
