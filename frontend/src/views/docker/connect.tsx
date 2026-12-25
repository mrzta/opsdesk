// Connecting Docker Hub or a registry. On the page while there is none yet, after that in a window from the + button.
import { PickButton } from "../vault/pick-button";
import { useState } from "preact/hooks";
import { ask } from "../../modal";
import { navigate } from "../../router";
import { op } from "../network/common";
import { Status, usePartAction } from "../settings/common";

export const connectRegistry = () => void ask<void>("Connect Docker Hub or a registry", (close) => <div class="web"><RegistryForm done={() => close()} /></div>);

export function RegistryForm({ done }: { done?: () => void }) {
  const act = usePartAction(async () => {});
  const [url, setUrl] = useState("");
  const [username, setUsername] = useState("");
  const [token, setToken] = useState("");

  async function connect(e: Event) {
    e.preventDefault();
    const r = await act.run(
      () => op<{ cid: string; name: string; kind: string }>("registry.connect", { url, username, token }),
      (res) => `Connected ${res.name}.`,
    );
    if (r) {
      setToken("");
      done?.();
      navigate(`/app/apps/registries/${encodeURIComponent(r.cid)}`);
    }
  }

  return (
    <>
      <p class="muted">
        For Docker Hub leave the address empty and use your Docker Hub username and an access token (Account settings
        → Personal access tokens, with Read/Write/Delete). For a private registry paste its address (for example
        https://registry.example.com) and credentials. Credentials are stored root-only, never shown again, and
        tested before saving.
      </p>
      <form class="net-form" onSubmit={connect} autoComplete="off">
        <label class="field">
          <span>Address (empty for Docker Hub)</span>
          <input
            id="reg-url" autofocus={!!done}
            class="mono"
            value={url}
            onInput={(e) => setUrl(e.currentTarget.value)}
            placeholder="https://cr.example.com"
            spellcheck={false}
          />
        </label>
        <label class="field">
          <span>Username</span>
          <input
            id="reg-user"
            class="mono"
            value={username}
            onInput={(e) => setUsername(e.currentTarget.value)}
            spellcheck={false}
          />
        </label>
        <label class="field">
          <span>Token</span>
          <input
            id="reg-token"
            class="mono"
            type="password"
            value={token}
            onInput={(e) => setToken(e.currentTarget.value)}
            autoComplete="off"
          />
        </label>
        <PickButton set={setToken} />
        <div class="btn-row">
          <button class="btn" type="submit" disabled={act.busy || !token || (!url.trim() && !username.trim())}>
            {act.busy ? "Connecting…" : "Connect"}
          </button>
        </div>
      </form>
      <Status error={act.error} note={act.note} />
    </>
  );
}
