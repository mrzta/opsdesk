// Cloudflare account keys: list, rename, replace or remove them. The form that adds one is also how
// "Connect a public domain" works.
import { PickButton } from "../../vault/pick-button";
import { useCallback, useEffect, useState } from "preact/hooks";
import { MoreHorizontal } from "lucide-preact";
import { read } from "../../../api";
import { ask } from "../../../modal";
import { errMessage, op } from "../common";
import { type MenuAt, PopMenu } from "../../files/menu";
import { St } from "../../dash/bits";
import { keyDomainsLabel, keyStatus, type CfKey, type CfZone } from "./data";

type Mode = { kind: "list" } | { kind: "add" } | { kind: "rename"; key: CfKey } | { kind: "replace"; key: CfKey };

export function KeyForm({
  mode,
  onBack,
  onDone,
}: {
  mode: Exclude<Mode, { kind: "list" }>;
  onBack: () => void;
  onDone: (message: string, warning?: boolean) => Promise<void>;
}) {
  const editing = mode.kind === "rename" ? mode.key : null;
  const replacing = mode.kind === "replace" ? mode.key : null;
  const [label, setLabel] = useState(editing?.label ?? replacing?.label ?? "");
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(e: Event) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      if (editing) {
        await op("cloudflare.key_rename", { id: editing.id, label: label.trim() });
        await onDone("Key renamed.");
      } else {
        const sending = token.trim();
        setToken(""); // cleared after sending; it never stays in the browser
        const added = await op<{ key: CfKey }>("cloudflare.key_add", { label: label.trim(), token: sending });
        let removeError = "";
        if (replacing) {
          try {
            await op("cloudflare.key_remove", { id: replacing.id });
          } catch (x) {
            removeError = `The new key ${added.key.label} is saved, but the old key could not be removed: ${errMessage(x)}`;
          }
        }
        if (removeError) await onDone(removeError, true);
        else await onDone(replacing ? "New key saved and the old key removed." : "Key saved.");
      }
    } catch (x) {
      setError(errMessage(x));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div class="dom-win cf-keywin">
      {replacing && (
        <p class="muted">The new key is added first. The old one is removed only after the new one works, so your domains keep a key.</p>
      )}
      {editing && <p class="muted">Rename the key's label. Only the name in OpsDesk changes; its access at Cloudflare stays the same.</p>}
      <form class="net-form" onSubmit={submit} autoComplete="off">
        <label class="field">
          <span>Label</span>
          <input
            required
            maxLength={80}
            autoComplete="off"
            value={label}
            placeholder="Home key"
            onInput={(e) => setLabel(e.currentTarget.value)}
          />
        </label>
        {mode.kind !== "rename" && (
          <>
            <ol class="dom-steps">
              <li>
                Create an API token at{" "}
                <a href="https://dash.cloudflare.com/profile/api-tokens" target="_blank" rel="noreferrer noopener">
                  Cloudflare
                </a>
                .
              </li>
              <li>Give it <strong>Zone: Read</strong> and <strong>DNS: Edit</strong> for all zones.</li>
              <li>Paste it here.</li>
            </ol>
            <label class="field">
              <span>Key</span>
              <input
                required
                type="password"
                autoComplete="off"
                autoCapitalize="off"
                spellcheck={false}
                value={token}
                onInput={(e) => setToken(e.currentTarget.value)}
              />
            </label>
            <PickButton set={setToken} />
          </>
        )}
        {error && <p class="error" role="alert">{error}</p>}
        <div class="btn-row">
          <button class="btn secondary" type="button" disabled={busy} onClick={busy ? undefined : onBack}>Cancel</button>
          <button class="btn" type="submit" disabled={busy || !label.trim() || (mode.kind !== "rename" && !token.trim())}>
            {busy ? "Checking…" : mode.kind === "rename" ? "Save" : replacing ? "Add new key" : "Save key"}
          </button>
        </div>
      </form>
    </div>
  );
}

function KeysWindow({ initialAdd, onChanged, close }: { initialAdd: boolean; onChanged?: () => void; close: (v?: void) => void }) {
  const [mode, setMode] = useState<Mode>(initialAdd ? { kind: "add" } : { kind: "list" });
  const [keys, setKeys] = useState<CfKey[] | null>(null);
  const [zones, setZones] = useState<CfZone[] | null>(null);
  const [zonesError, setZonesError] = useState("");
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [noteWarns, setNoteWarns] = useState(false);
  const [busy, setBusy] = useState(false);
  const [menu, setMenu] = useState<MenuAt | null>(null);
  const [removing, setRemoving] = useState<CfKey | null>(null);

  const load = useCallback(async () => {
    try {
      const k = await read<{ keys: CfKey[] }>("cloudflare.keys");
      setKeys(k.keys);
    } catch (e) {
      setError(errMessage(e));
    }
    try {
      const z = await read<{ zones: CfZone[] }>("cloudflare.zones");
      setZones(z.zones);
      setZonesError("");
    } catch (e) {
      setZonesError(errMessage(e));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function changed(message: string, warning = false) {
    setNote(message);
    setNoteWarns(warning);
    setError("");
    setMode({ kind: "list" });
    await load();
    onChanged?.();
  }

  async function removeKey(k: CfKey) {
    setBusy(true);
    setError("");
    try {
      await op("cloudflare.key_remove", { id: k.id });
      setRemoving(null);
      await changed("Key removed.");
    } catch (e) {
      setError(errMessage(e));
    } finally {
      setBusy(false);
    }
  }

  function domainsLine(k: CfKey): string {
    if (!zones) return zonesError ? "Domains could not be checked" : "Looking up its domains…";
    return keyDomainsLabel(k, zones);
  }

  function openMenu(e: MouseEvent, k: CfKey) {
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    setError("");
    setMenu({
      x: r.right - 208,
      y: r.bottom + 4,
      title: k.label || "Key",
      items: [
        { label: "Rename", run: () => (setNote(""), setMode({ kind: "rename", key: k })) },
        { label: "Replace", run: () => (setNote(""), setMode({ kind: "replace", key: k })) },
        null,
        { label: "Remove", danger: true, run: () => (setNote(""), setRemoving(k)) },
      ],
    });
  }

  if (mode.kind !== "list") {
    return (
      <div class="dom-win cf-keywin">
        <KeyForm
          key={`${mode.kind}-${mode.kind === "add" ? "new" : mode.key.id}`}
          mode={mode}
          onBack={() => {
            setError("");
            setMode({ kind: "list" });
          }}
          onDone={changed}
        />
        {error && <p class="error" role="alert">{error}</p>}
      </div>
    );
  }

  const removeReach = removing && zones ? zones.filter((z) => z.keys.includes(removing.id)).map((z) => z.name).join(", ") : "";
  const removeText = removeReach || (zones ? "none of your domains" : "its domains");

  return (
    <div class="dom-win cf-keywin">
      {error && <p class="error" role="alert">{error}</p>}
      {note && <p class={noteWarns ? "warn-line" : "ok-note"} role={noteWarns ? "alert" : "status"}>{note}</p>}
      {zonesError && <p class="s">Could not ask Cloudflare which domains each key reaches: {zonesError}</p>}
      {!keys && <p class="muted">Reading saved keys…</p>}
      {keys && !keys.length && <p class="muted">No Cloudflare keys saved yet. Add one to see and change public DNS records.</p>}
      {keys && keys.length > 0 && (
        <ul class="rows cf-keys" aria-label="Cloudflare keys">
          {keys.map((k) => {
            const cert = k.kind === "certificate" || k.id.startsWith("cert:");
            const st = keyStatus(k);
            if (cert) {
              const dom = k.id.startsWith("cert:") ? k.id.slice(5) : k.label;
              return (
                <li key={k.id}>
                  <span class="two">
                    <strong>Used for the certificate of {dom}</strong>
                    <small>Certificate key</small>
                  </span>
                  <St tone={st.tone}>{st.label}</St>
                </li>
              );
            }
            return (
              <li key={k.id}>
                <span class="two">
                  <strong>{k.label || "Unnamed key"}</strong>
                  <small>{domainsLine(k)}</small>
                </span>
                <St tone={st.tone}>{st.label}</St>
                <button type="button" class="bt dom-more" aria-label={`Actions for ${k.label || "key"}`} onClick={(e) => openMenu(e, k)}>
                  <MoreHorizontal size={18} aria-hidden="true" />
                </button>
              </li>
            );
          })}
        </ul>
      )}
      {removing && (
        <div class="confirm cf-confirm" role="group" aria-label={`Remove ${removing.label || "key"}`}>
          <strong>Remove {removing.label || "this key"}?</strong>
          <p class="muted">
            This changes nothing at Cloudflare. OpsDesk will no longer reach {removeText} with this key.
          </p>
          <div class="btn-row">
            <button type="button" class="btn danger" disabled={busy} onClick={() => void removeKey(removing)}>
              {busy ? "Removing…" : "Remove"}
            </button>
            <button type="button" class="btn secondary" disabled={busy} onClick={() => setRemoving(null)}>Cancel</button>
          </div>
        </div>
      )}
      <p class="s">A key is never shown again after it is saved. Removing one here changes nothing at Cloudflare.</p>
      <div class="btn-row">
        <button type="button" class="btn secondary" onClick={() => close()}>Close</button>
        <button type="button" class="btn" onClick={() => { setError(""); setNote(""); setRemoving(null); setMode({ kind: "add" }); }}>
          Add a key
        </button>
      </div>
      {menu && <PopMenu at={menu} onClose={() => setMenu(null)} />}
    </div>
  );
}

export function openKeysWindow(opts: { add?: boolean; onChanged?: () => void } = {}) {
  return ask<void>(opts.add ? "Add a Cloudflare key" : "Cloudflare keys", (close) => (
    <div class="web"><KeysWindow initialAdd={!!opts.add} onChanged={opts.onChanged} close={close} /></div>
  ));
}
