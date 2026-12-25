// The settings (env names) a stack uses, one row each: type a value or pick it from the vault.
import { pickFromVault, type VaultRef } from "../../../src/views/vault/pick";

/** A value to be set, with where it came from when it was picked from the vault. */
export type Value = { value: string; ref?: VaultRef };
export type Values = Record<string, Value>;

// The same names the server accepts (STACK_ENV_NAME in opsdesk/helper.py), and which ones it treats as secret.
const NAME_OK = /^[A-Za-z_]\w{0,127}$/;
const SECRET = /pass|pwd|secret|token|key|cred|auth|dsn|url/i;

export type Used = { name: string; required: boolean; hasDefault: boolean };

/** Every ${NAME}, ${NAME:-default} and ${NAME:?why} of the compose text, then the env file's other names. */
export function usedNames(compose: string, envKeys: string[]): Used[] {
  const found = new Map<string, Used>();
  const lines = compose.split("\n").filter((l) => !l.trimStart().startsWith("#")).join("\n");
  for (const m of lines.replaceAll("$$", "").matchAll(/\$\{([A-Za-z_]\w*)(:?[-?+]|\})/g)) {
    const [, name, op] = m;
    if (name.startsWith("COMPOSE_")) continue;
    const u = found.get(name) ?? { name, required: false, hasDefault: false };
    if (op === "}" || op.endsWith("?")) u.required = true;
    if (op.endsWith("-")) u.hasDefault = true;
    found.set(name, u);
  }
  for (const name of envKeys) {
    if (NAME_OK.test(name) && !found.has(name)) found.set(name, { name, required: false, hasDefault: false });
  }
  return [...found.values()];
}

/** What goes to the server: the values to set, their vault ids, and the names to take out. */
export function changes(compose: string, envKeys: string[], values: Values, unset: string[]) {
  const names = new Set(usedNames(compose, envKeys).map((u) => u.name));
  const set = Object.entries(values).filter(([name, v]) => names.has(name) && v.value !== "" && !unset.includes(name));
  return {
    env_set: Object.fromEntries(set.map(([name, v]) => [name, v.value])),
    env_unset: unset.filter((name) => names.has(name)),
    vault_refs: Object.fromEntries(set.flatMap(([name, v]) => (v.ref ? [[name, v.ref]] : []))),
  };
}

export function Settings({
  server,
  compose,
  envKeys,
  linked,
  values,
  unset,
  onValues,
  onUnset,
}: {
  server: string;
  compose: string;
  envKeys: string[];
  linked: Record<string, VaultRef>;
  values: Values;
  unset: string[];
  onValues: (next: (old: Values) => Values) => void;
  onUnset: (next: string[]) => void;
}) {
  const rows = usedNames(compose, envKeys);

  async function pick(name: string) {
    const got = await pickFromVault(server);
    if (got) onValues((old) => ({ ...old, [name]: got }));
  }

  if (!rows.length) return <p class="dk-muted">The compose file uses no settings.</p>;
  return (
    <ul class="sk-settings">
      {rows.map(({ name, required, hasDefault }) => {
        const v = values[name];
        const kept = envKeys.includes(name);
        const off = unset.includes(name);
        const missing = required && !v?.value && (!kept || off);
        const fromVault = v?.value ? !!v.ref : kept && !!linked[name];
        return (
          <li key={name} class="sk-setting">
            <label for={`sk-set-${name}`} class="sk-mono">{name}</label>
            <input
              id={`sk-set-${name}`}
              type={(v?.ref || SECRET.test(name) ? "password" : "text") as "password"}
              autocomplete="off"
              spellcheck={false}
              disabled={off}
              value={v?.value ?? ""}
              placeholder={off ? "Will be removed" : kept ? "Kept as it is" : hasDefault ? "The default is used" : ""}
              onInput={(e) => {
                const value = e.currentTarget.value;
                onValues((old) => ({ ...old, [name]: { value } })); // typed by hand: no longer the vault's
              }}
            />
            <button type="button" class="dk-btn" disabled={off} onClick={() => void pick(name)}>
              Pick from Passwords
            </button>
            <span class="sk-setnote">
              {missing && <span class="sk-missing">Missing</span>}
              {fromVault && !off && <span class="dk-muted">From Passwords</span>}
              {kept && (
                <button type="button" class="dk-link" onClick={() => onUnset(off ? unset.filter((n) => n !== name) : [...unset, name])}>
                  {off ? "Keep it" : "Remove"}
                </button>
              )}
            </span>
          </li>
        );
      })}
    </ul>
  );
}
