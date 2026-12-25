// Making a stack or changing one: the file first, then what the server found in it and the risks to accept.
import { useEffect, useRef, useState } from "preact/hooks";
import { call, read } from "../../../src/api";
import { errText } from "../../pieces";
import { CheckStep } from "./check";
import { TwoFactor, UpNote } from "./risks";
import { changes, Settings, type Values } from "./settings";
import { bytes, COMPOSE_MAX, ENV_MAX, errCode, errList, type Found, type Server, type StackDetail, type Up } from "./types";

export type ChangeInfo = { name: string; compose: string; envKeys: string[]; linked: StackDetail["vault_refs"] };

const NAME_OK = /^[a-z0-9][a-z0-9_-]{0,39}$/;

function resultText(name: string, up: Up): string {
  if (up.started) return `${name} started.`;
  if (up.reason) return `${name} did not start.`;
  return `${name} saved. It was not running.`;
}

export function StackForm({
  host,
  change,
  onClose,
}: {
  host: Server;
  change: ChangeInfo | null;
  onClose: (saved?: { name: string; text: string }) => void;
}) {
  const [step, setStep] = useState<1 | 2>(1);
  const [name, setName] = useState(change?.name ?? "");
  const [compose, setCompose] = useState(change?.compose ?? "");
  const [env, setEnv] = useState("");
  const [newEnv, setNewEnv] = useState(false); // "Paste an env file" instead of the fields
  const [values, setValues] = useState<Values>({});
  const [unset, setUnset] = useState<string[]>([]);
  const [found, setFound] = useState<Found | null>(null);
  const [ticked, setTicked] = useState<string[]>([]);
  const [checking, setChecking] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [twoFactor, setTwoFactor] = useState("");
  const [result, setResult] = useState<Up | null>(null);
  // The first try wrote the stack but it did not start: from here on it is a change of that stack.
  const [made, setMade] = useState(false);
  const [madeEnvKeys, setMadeEnvKeys] = useState<string[]>([]);
  const exists = !!change || made;
  const composePicker = useRef<HTMLInputElement>(null);
  const envPicker = useRef<HTMLInputElement>(null);
  const root = useRef<HTMLDivElement>(null);
  const nameField = useRef<HTMLInputElement>(null);
  const composeField = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    (change ? composeField : nameField).current?.focus();
  }, []);
  // A new step takes the focus with it, so Tab starts at the top of what is shown.
  useEffect(() => {
    if (step === 2 || result) root.current?.focus({ preventScroll: true });
  }, [step, result]);

  const nameOk = NAME_OK.test(name);
  const sizeOk = bytes(compose) <= COMPOSE_MAX && bytes(env) <= ENV_MAX;
  const ready = nameOk && !!compose.trim() && sizeOk && !checking;
  // A change sends a whole env file only when one was pasted; otherwise the server keeps its own (null)
  // and takes the single values typed or picked here.
  const envSent: string | null = newEnv ? env : exists ? null : "";
  const envKeys = change?.envKeys ?? madeEnvKeys;
  const single = newEnv
    ? { env_set: {}, env_unset: [], vault_refs: {} }
    : changes(compose, envKeys, values, unset);

  async function pickFile(e: Event, into: "compose" | "env") {
    const input = e.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = "";
    if (!file) return;
    const text = await file.text();
    if (into === "compose") setCompose(text);
    else {
      setEnv(text);
      setNewEnv(true);
    }
  }

  async function doCheck() {
    setChecking(true);
    setError("");
    setTwoFactor("");
    try {
      const { env_set, env_unset } = single;
      const r = await call<Found>("docker.stack_check", { host_id: host.host_id, name, compose, env: envSent, env_set, env_unset });
      setFound(r);
      setTicked([]);
      setStep(2);
    } catch (e) {
      if (errCode(e) === "two_factor_required") setTwoFactor(errText(e));
      else setError(errText(e));
    } finally {
      setChecking(false);
    }
  }

  async function doSave() {
    if (!found) return;
    setSaving(true);
    setError("");
    setTwoFactor("");
    try {
      const accepted = found.risks; // exactly the texts shown and ticked
      const op = exists ? "docker.stack_change" : "docker.stack_create";
      let r = await call<Up>(op, { host_id: host.host_id, name, compose, env: envSent, accepted_risks: accepted, ...single });
      if (made && !r.started && !r.reason) {
        // A change never starts a stack that is not running; this one is still waiting for its first start.
        const s = await call<Up>("docker.stack_start", { host_id: host.host_id, name, accepted_risks: accepted });
        r = { ...s, vault_note: r.vault_note };
      }
      if (!change && !r.started) {
        try {
          const d = await read<StackDetail>("docker.stack", { host_id: host.host_id, name });
          setMadeEnvKeys(d.env_keys);
        } catch {
          // The save still worked: the next check can keep using the empty key list if the detail is unavailable.
        }
      }
      setResult(r);
      if (!change && !r.started) setMade(true);
      if (r.started || !r.reason) {
        setEnv(""); // no value is kept once it has started, or was saved to a stopped stack
        setValues({});
        setUnset([]);
        setNewEnv(false);
      }
    } catch (e) {
      const code = errCode(e);
      if (code === "risks_not_accepted") {
        setFound((f) => (f ? { ...f, risks: errList(e, "risks"), problems: errList(e, "problems") } : f));
        setTicked([]);
        setError("The server found these risks: read them and tick each one.");
      } else if (code === "port_in_use") {
        setFound((f) => (f ? { ...f, problems: errList(e, "problems") } : f));
        setError("A port it wants is taken.");
      } else if (code === "two_factor_required") {
        setTwoFactor(errText(e));
      } else {
        setError(errText(e));
      }
    } finally {
      setSaving(false);
    }
  }

  if (result) {
    return (
      <div ref={root} tabIndex={-1} class="sk-form">
        <div class="sk-formhead">
          <h2 class="ph-section">{change ? `${name} changed` : `${name} made`}</h2>
          <span class="dk-muted">on {host.name}</span>
        </div>
        <UpNote up={result} kind={change ? "change" : "create"} />
        <div class="dk-actions">
          {!result.started && (
            <button
              type="button"
              class="dk-btn"
              onClick={() => {
                setResult(null);
                setStep(1);
              }}
            >
              Edit the file
            </button>
          )}
          <button type="button" class="dk-btn primary" onClick={() => onClose({ name, text: resultText(name, result) })}>
            Done
          </button>
        </div>
      </div>
    );
  }

  return (
    <div
      ref={root}
      tabIndex={-1}
      class="sk-form"
      onKeyDown={(e) => {
        // Escape goes back a step, never out of the form: that would drop the file.
        if (e.key === "Escape" && step === 2 && !saving) setStep(1);
      }}
    >
      <div class="sk-formhead">
        <h2 class="ph-section">{exists ? `Change ${name}` : "New stack"}</h2>
        <span class="dk-muted">on {host.name}</span>
      </div>
      {error && (
        <p class="dk-err" role="alert">
          {error}
        </p>
      )}
      {twoFactor && <TwoFactor message={twoFactor} />}

      {step === 2 && found ? (
        <CheckStep
          name={name}
          found={found}
          change={exists}
          ticked={ticked}
          onTick={setTicked}
          checking={checking}
          saving={saving}
          onBack={() => setStep(1)}
          onRecheck={() => void doCheck()}
          onGo={() => void doSave()}
        />
      ) : (
        <form
          class="sk-fields ph-form"
          onSubmit={(e) => {
            e.preventDefault();
            if (ready) void doCheck();
          }}
        >
          {exists ? (
            <p class="sk-hint">
              The name <b class="sk-mono">{name}</b> cannot change. Make a new stack for another name.
            </p>
          ) : (
            <label class="dk-field">
              <span>Name</span>
              <input
                ref={nameField}
                value={name}
                maxLength={40}
                autocomplete="off"
                spellcheck={false}
                placeholder="photos"
                onInput={(e) => setName(e.currentTarget.value)}
              />
              <small class={name && !nameOk ? "dk-err" : "dk-muted"}>
                Up to 40 small letters, numbers, - or _. It starts with a letter or number.
              </small>
            </label>
          )}

          <div class="sk-field">
            <div class="sk-fieldhead">
              <label for="sk-compose">Compose file</label>
              <span class={bytes(compose) > COMPOSE_MAX ? "sk-hint bad" : "sk-hint"}>
                {compose ? `${compose.split("\n").length} lines · ${Math.ceil(bytes(compose) / 1024)} of 64 KiB` : ""}
              </span>
              <button type="button" class="dk-btn" onClick={() => composePicker.current?.click()}>
                Open a file…
              </button>
            </div>
            <textarea
              id="sk-compose"
              ref={composeField}
              class="sk-code"
              spellcheck={false}
              autocomplete="off"
              value={compose}
              onInput={(e) => setCompose(e.currentTarget.value)}
              placeholder={'services:\n  web:\n    image: nginx:alpine\n    ports:\n      - "8080:80"'}
            />
            <input
              ref={composePicker}
              type="file"
              accept=".yml,.yaml"
              hidden
              onChange={(e) => void pickFile(e, "compose")}
            />
          </div>

          <div class="sk-field">
            <div class="sk-fieldhead">
              <span class="sk-label">Settings</span>
            </div>
            {!newEnv && (
              <Settings
                server={host.name}
                compose={compose}
                envKeys={envKeys}
                linked={change?.linked ?? {}}
                values={values}
                unset={unset}
                onValues={setValues}
                onUnset={setUnset}
              />
            )}
            <label class="sk-checkline">
              <input
                type="checkbox"
                checked={newEnv}
                onChange={(e) => {
                  setNewEnv(e.currentTarget.checked);
                  if (!e.currentTarget.checked) setEnv("");
                }}
              />
              <span>Paste an env file{change ? " (it replaces the one there)" : ""}</span>
            </label>
            {newEnv && (
              <>
                <div class="sk-fieldhead">
                  <span class={bytes(env) > ENV_MAX ? "sk-hint bad" : "sk-hint"}>
                    {env ? `${Math.ceil(bytes(env) / 1024)} of 16 KiB` : change ? "An empty one removes the env file." : ""}
                  </span>
                  <button type="button" class="dk-btn" onClick={() => envPicker.current?.click()}>
                    Open a file…
                  </button>
                </div>
                <textarea
                  id="sk-env"
                  aria-label="Env file"
                  class="sk-code sk-code-sm"
                  spellcheck={false}
                  autocomplete="off"
                  value={env}
                  onInput={(e) => setEnv(e.currentTarget.value)}
                  placeholder={"KEY=value\nANOTHER_KEY=value"}
                />
                <input ref={envPicker} type="file" hidden onChange={(e) => void pickFile(e, "env")} />
              </>
            )}
            <p class="sk-hint">Values are secrets: the server keeps them and they are never shown again.</p>
          </div>

          <div class="dk-actions">
            <button type="button" class="dk-btn" onClick={() => onClose(made ? { name, text: `${name} did not start.` } : undefined)}>
              Cancel
            </button>
            <button type="submit" class="dk-btn primary" disabled={!ready}>
              {checking ? "Checking…" : "Check and continue"}
            </button>
          </div>
        </form>
      )}
    </div>
  );
}
