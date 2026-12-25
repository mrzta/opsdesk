// The Windows app's look for the shared Blocked addresses page.
import { BlockedAddresses, type Skin } from "../../../src/views/security/blocked";
import { Explain } from "./explain";
import { rowKeys, useMenu } from "./ui";
import "./security.css";

const skin: Skin = {
  btn: "dk-btn", primary: "dk-btn primary", secondary: "dk-btn", link: "dk-link",
  form: "dk-form", field: "dk-field", input: "se-input", select: "se-select", grid: "se-formgrid", actions: "dk-actions",
  muted: "dk-muted", error: "dk-err", warn: "se-warn", ok: "se-okline", Explain, useMenu, rowKeys,
};

export function Blocked(props: Omit<Parameters<typeof BlockedAddresses>[0], "skin">) {
  return <BlockedAddresses {...props} skin={skin} />;
}
