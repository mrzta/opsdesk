// The window that removes a stack: its name typed exactly, and whether its data goes too.
import { useEffect, useRef, useState } from "preact/hooks";
import { call } from "../../../src/api";
import { ask } from "../../../src/modal";
import { openPage } from "../../nav";
import { errText } from "../../pieces";
import { errCode, type Server } from "./types";

/** Asks, then removes; resolves with what to say, or undefined when nothing was removed. */
export function askRemove(host: Server, name: string): Promise<string | undefined> {
  return ask<string>(`Remove ${name}?`, (close) => <RemoveAsk host={host} name={name} close={close} />);
}

function RemoveAsk({ host, name, close }: { host: Server; name: string; close: (text?: string) => void }) {
  const [typed, setTyped] = useState("");
  const [volumes, setVolumes] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [twoFactor, setTwoFactor] = useState("");
  const field = useRef<HTMLInputElement>(null);

  useEffect(() => field.current?.focus(), []);

  async function go() {
    setBusy(true);
    setError("");
    setTwoFactor("");
    try {
      const r = await call<{ kept_folder: string }>("docker.stack_remove", {
        host_id: host.host_id,
        name,
        confirm: typed,
        volumes,
      });
      close(r.kept_folder ? `${name} removed. Its folder stays at ${r.kept_folder}.` : `${name} removed.`);
    } catch (e) {
      if (errCode(e) === "two_factor_required") setTwoFactor(errText(e));
      else setError(errText(e));
      setBusy(false);
    }
  }

  return (
    <div class="sk-form">
      <p class="dk-muted">
        Its containers are removed. Its volumes and the data in them stay, unless you also delete its data.
      </p>
      <label class="dk-field">
        <span>Type {name} to be sure</span>
        <input
          ref={field}
          value={typed}
          autocomplete="off"
          spellcheck={false}
          onInput={(e) => setTyped(e.currentTarget.value)}
        />
      </label>
      <label class="sk-checkline">
        <input type="checkbox" checked={volumes} onChange={(e) => setVolumes(e.currentTarget.checked)} />
        <span>Also delete its data (its volumes and its folder)</span>
      </label>
      {error && (
        <p class="dk-err" role="alert">
          {error}
        </p>
      )}
      {twoFactor && (
        <p class="sk-2fa" role="alert">
          {twoFactor}{" "}
          <button type="button" class="dk-link" onClick={() => openPage("/settings/security")}>
            Open security settings
          </button>
        </p>
      )}
      {!volumes && <p class="sk-hint">Left unticked, its data stays on the server and can be used by a stack made with the same volumes.</p>}
      <div class="dk-actions">
        <button type="button" class="dk-btn" disabled={busy} onClick={() => close()}>
          Cancel
        </button>
        <button type="button" class="dk-btn danger" disabled={busy || typed !== name} onClick={() => void go()}>
          {busy ? "Removing…" : "Remove"}
        </button>
      </div>
    </div>
  );
}
