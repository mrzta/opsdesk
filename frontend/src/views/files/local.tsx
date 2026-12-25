// Files on this server: a folder inside the container (the state volume by default, or whatever is
// mounted at OPSDESK_VPN_FILES).
import { FileBrowser } from "./browser";
import type { Spot } from "./ops";
import { useMachines } from "./places-model";

const spot: Spot = { kind: "local", cid: "", bucket: "" };

export function LocalView() {
  const here = useMachines(null).machines[0];
  return <FileBrowser spot={spot} title={here.name} home={{ href: "/app/files", label: "Machines" }} />;
}
