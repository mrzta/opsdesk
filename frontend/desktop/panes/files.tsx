import { Folder } from "lucide-preact";
import type { Device } from "../../src/types";
import { openPage } from "../nav";
import { Browser } from "./browser";
import { PaneHead } from "./head";
import { notConnected, sourceOf } from "./source";
import "./dialogs.css";

export { canFiles } from "./source";

export function FilesPane({ device, onClose }: { device: Device; onClose: () => void }) {
  // Keyed by machine: nothing of the last one stays, and its late answers go nowhere.
  if (!notConnected(device)) return <Browser key={device.host_id} source={sourceOf(device)} name={device.name} onClose={onClose} />;
  return (
    <section class="pp" aria-label={`Files on ${device.name}`}>
      <PaneHead icon={<Folder size={16} aria-hidden="true" />} name="Files" where={device.name} onClose={onClose} />
      <div class="pp-say">
        <p>
          OpsDesk runs in a container on {device.name} and can't see the server around it yet. Connect it once, with one command,
          for its files, a terminal and its updates.
        </p>
        <button type="button" class="primary" onClick={() => openPage("/add?self")}>Connect {device.name}</button>
      </div>
    </section>
  );
}
