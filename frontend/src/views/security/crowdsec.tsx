// The website's look for the shared Blocked addresses page.
import { Explain } from "../ask/explain";
import { BlockedAddresses, openBlock, type Skin } from "./blocked";
import type { Machine } from "./blocked-model";

const skin: Skin = {
  btn: "bt", primary: "btn", secondary: "btn secondary", link: "btn-link",
  form: "net-form", field: "field", input: "", select: "", grid: "form-grid", actions: "btn-row",
  muted: "s", error: "error", warn: "warn-line", ok: "s", Explain,
};

export function Blocked(props: Omit<Parameters<typeof BlockedAddresses>[0], "skin">) {
  return <BlockedAddresses {...props} skin={skin} />;
}

export function openBlockWindow(opts: { servers: Machine[]; hostId?: string; onDone: () => void }) {
  openBlock(skin, opts);
}
