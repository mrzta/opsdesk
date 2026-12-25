// Beside a field for another service's key or password: fill it from the vault instead of pasting.
import { useState } from "preact/hooks";
import "./pick-button.css";
import "./phone-vault.css";

/** Never inside the field's <label>: there a click on the label would press it. The vault's code is
 * only loaded when it is pressed. */
export function PickButton({ set }: { set: (value: string) => void }) {
  const [failed, setFailed] = useState(false);
  async function pick() {
    setFailed(false);
    const m = await import("./pick").catch(() => null);
    if (!m) return setFailed(true);
    const got = await m.pickFromVault("");
    if (got) set(got.value);
  }
  return (
    <button type="button" class="vp-take" onClick={() => void pick()}>
      {failed ? "Passwords could not be opened. Try again" : "Pick from Passwords"}
    </button>
  );
}
