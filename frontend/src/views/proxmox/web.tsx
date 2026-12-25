// The shared Proxmox screen in the web interface, with the styles the Windows app brings itself.
import { Screen } from ".";
import "./web.css";

export function ProxmoxView({ path }: { path: string }) {
  return (
    // Devices is a full-width page: "board" is the edge its List and Map have.
    <div class="board px-web">
      <Screen path={path} />
    </div>
  );
}
