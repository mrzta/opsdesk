// AI assistant: provider and key, models and the morning summary, a test request, and the last audit's cost.
import { PickButton } from "../vault/pick-button";
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { op } from "../network/common";
import { Ask, Status, Trail, useLoader, usePartAction } from "./common";
import { Skeleton } from "../../ui";
import { failText } from "../../crash";

type AiSettings = {
  provider: string;
  base_url: string;
  audit_model: string;
  nightly_model: string;
  nightly: boolean;
  morning_time: string;
  token_budget: number;
  key_set: boolean;
  key_last4: string;
  error?: string;
};
type AiViewData = {
  settings: AiSettings;
  base_url_display: string;
  endpoint_label: string;
  providers: Record<string, string>;
  models: string[];
  models_error: string;
  anthropic_defaults: string[];
  needs_address: string[];
  use: Use;
};
type Use = { limit: number; used: number; areas: { key: string; name: string; sends: string; on: boolean; tokens: number; calls: number }[] };
type ConnectResult = { ok: boolean; models: string[]; error: string; base_url: string; endpoint_label: string };
type TestResult = { ok: boolean; message: string };

export function AiView() {
  const { data, error, reload } = useLoader<AiViewData>(() => read<AiViewData>("ai.settings"), []);
  return (
    <>
      <Trail here="AI assistant" parent={[{ href: "/app/settings/integrations", label: "Integrations" }]} />
      <h2 class="ph-section">AI assistant</h2>
      {error && <p class="error" role="alert">{error}</p>}
      {!data && !error && <Skeleton />}
      {data && <AiForm data={data} reload={reload} />}
    </>
  );
}

function AiForm({ data, reload }: { data: AiViewData; reload: () => Promise<void> }) {
  const s = data.settings;
  const [provider, setProvider] = useState(s.provider);
  const [baseUrl, setBaseUrl] = useState(s.base_url);
  const [apiKey, setApiKey] = useState("");
  const [auditModel, setAuditModel] = useState(s.audit_model);
  const [nightlyModel, setNightlyModel] = useState(s.nightly_model);
  const [tokenBudget, setTokenBudget] = useState(String(s.token_budget));
  const [nightly, setNightly] = useState(!!s.nightly);
  const [morningTime, setMorningTime] = useState(s.morning_time || "08:00");
  const [testNote, setTestNote] = useState("");
  const [testError, setTestError] = useState("");
  const [testBusy, setTestBusy] = useState(false);

  const connectAct = usePartAction(reload);
  const saveAct = usePartAction(reload);
  const clearAct = usePartAction(reload);
  const sendAct = usePartAction(reload);

  // The server is the source of truth: after a connect or save, show what it stored.
  useEffect(() => {
    setProvider(s.provider);
    setBaseUrl(s.base_url);
    setAuditModel(s.audit_model);
    setNightlyModel(s.nightly_model);
    setTokenBudget(String(s.token_budget));
    setNightly(!!s.nightly);
    setMorningTime(s.morning_time || "08:00");
    setApiKey("");
  }, [data]);

  const providerChanged = provider !== s.provider;
  const baseChanged = data.needs_address.includes(provider) && baseUrl.trim() !== (s.base_url || "");
  const keyChanged = !!apiKey.trim();
  const needsConnect = providerChanged || baseChanged || keyChanged;
  const local = data.needs_address.includes(provider);
  const ready = local ? !!baseUrl.trim() : keyChanged || (s.key_set && !providerChanged);
  const connected = s.key_set || (data.needs_address.includes(s.provider) && !!s.base_url);

  async function connect(e: Event) {
    e.preventDefault();
    const r = await connectAct.run(
      async () => {
        const res = await op<ConnectResult>("ai.connect", {
          provider,
          base_url: data.needs_address.includes(provider) ? baseUrl.trim() : "",
          api_key: apiKey,
        });
        if (!res.ok) throw new Error(`Could not load models: ${res.error || "unknown error"}`);
        return res;
      },
      (res) =>
        res.models.length
          ? `Connected. Loaded ${res.models.length} model${res.models.length === 1 ? "" : "s"}.`
          : "Connected.",
    );
    if (r) setApiKey("");
  }

  async function save(e: Event) {
    e.preventDefault();
    await saveAct.run(
      () =>
        op("ai.save_settings", {
          provider: s.provider,
          base_url: s.base_url || "",
          audit_model: auditModel,
          nightly_model: nightlyModel,
          token_budget: tokenBudget,
          nightly,
          morning_time: morningTime,
        }),
      () => "Saved.",
    );
  }

  async function sendNow() {
    await sendAct.run(
      () => op<{ id: string; sent: number; source: string; attempted: number; first_error: string }>("morning.send"),
      (r) => !r.attempted
        ? "Saved, but no alert destinations are enabled."
        : r.sent
          ? r.first_error
            ? `Sent to ${r.sent} destination${r.sent === 1 ? "" : "s"}; delivery failed: ${r.first_error}`
            : `Sent to ${r.sent} destination${r.sent === 1 ? "" : "s"}.`
          : `Saved, but delivery failed${r.first_error ? `: ${r.first_error}` : "."}`,
    );
  }

  async function runTest() {
    setTestBusy(true);
    setTestError("");
    setTestNote("");
    try {
      const r = await op<TestResult>("ai.test", {
        provider: s.provider,
        base_url: s.base_url || "",
        audit_model: auditModel,
        nightly_model: nightlyModel,
        token_budget: tokenBudget,
        api_key: apiKey,
      });
      if (r.ok) setTestNote(r.message);
      else setTestError(r.message);
    } catch (e) {
      setTestError(failText(e));
    } finally {
      setTestBusy(false);
    }
  }

  async function clearKey() {
    const r = await clearAct.run(
      () =>
        op("ai.save_settings", {
          provider: s.provider,
          base_url: s.base_url || "",
          audit_model: auditModel,
          nightly_model: nightlyModel,
          token_budget: tokenBudget,
          nightly,
          morning_time: morningTime,
          clear_key: true,
        }),
      () => "Saved key removed.",
    );
    if (r) setApiKey("");
  }

  const models = data.models;
  const providerLabel = data.providers[provider] ?? provider;

  return (
    <div class="stack">
      <p class="muted">
        Paste a key from any provider below, or use a model on your own machine. AI never changes anything by itself: it
        explains and offers buttons. Passwords and keys are taken out of everything it is sent.
      </p>
      {s.error && <p class="error" role="alert">{s.error}</p>}

      <section aria-labelledby="ai-connect">
        <h2 id="ai-connect">Connect</h2>
        <form class="net-form" onSubmit={connect} autoComplete="off">
          <label class="field">
            <span>Provider</span>
            <select
              id="ai-provider"
              value={provider}
              onChange={(e) => setProvider(e.currentTarget.value)}
            >
              {Object.entries(data.providers).map(([key, label]) => (
                <option key={key} value={key}>
                  {label}
                </option>
              ))}
            </select>
          </label>
          <label class="field">
            <span>API key</span>
            <input
              id="ai-key"
              type="password"
              class="mono"
              value={apiKey}
              onInput={(e) => setApiKey(e.currentTarget.value)}
              autoComplete="off"
              spellcheck={false}
              placeholder={
                s.key_set && !providerChanged ? `Saved, ends in ${s.key_last4 || "••••"}. Leave blank to keep it` : local ? "Only if it asks for one" : "Paste your API key"
              }
            />
          </label>
          <PickButton set={setApiKey} />
          {local && (
            <label class="field">
              <span>Address</span>
              <input
                id="ai-base-url"
                class="mono"
                value={baseUrl}
                onInput={(e) => setBaseUrl(e.currentTarget.value)}
                autoComplete="off"
                spellcheck={false}
                placeholder={provider === "ollama" ? "http://192.168.1.20:11434" : "https://your-endpoint.example/v1"}
              />
            </label>
          )}
          <p class="sub">
            {provider === "opencode" && !providerChanged && data.endpoint_label ? (
              <>Connected to <strong>{data.endpoint_label}</strong>.</>
            ) : provider === "opencode" ? (
              "Go (subscription) and Zen (pay as you go) keys both work; Connect finds out which one it is."
            ) : provider === "ollama" ? (
              "The address of the machine Ollama runs on. It must listen on the network, not only on itself. Nothing leaves your network."
            ) : provider === "openai" ? (
              "Any service that speaks the OpenAI chat format, with /v1 at the end if it uses one."
            ) : (
              "Connect lists the models this key can use."
            )}
          </p>
          <div class="btn-row">
            <button class="btn" type="submit" disabled={connectAct.busy || !needsConnect || !ready}>
              {connectAct.busy ? "Connecting…" : "Connect"}
            </button>
            {s.key_set && (
              <Ask
                label="Remove saved key"
                title="Remove the saved API key?"
                confirmLabel="Remove key"
                busy={clearAct.busy}
                secondary
                onConfirm={clearKey}
              >
                Everything that uses AI stops until you connect a key again. The key itself is not revoked at{" "}
                {providerLabel}.
              </Ask>
            )}
          </div>
        </form>
        <Status error={connectAct.error} note={connectAct.note} />
        <Status error={clearAct.error} note={clearAct.note} />
        {data.models_error && (
          <p class="error" role="alert">
            Not connected: {data.models_error}
          </p>
        )}
      </section>

      <section aria-labelledby="ai-models">
        <h2 id="ai-models">Models</h2>
        <form class="net-form" onSubmit={save} autoComplete="off">
          <label class="field">
            <span>For questions and hard problems</span>
            <ModelField
              id="ai-audit-model"
              value={auditModel}
              models={models}
              fallback={s.provider === "anthropic" ? data.anthropic_defaults[0] : ""}
              onChange={setAuditModel}
            />
          </label>
          <label class="field">
            <span>For quick, frequent jobs</span>
            <ModelField
              id="ai-nightly-model"
              value={nightlyModel}
              models={models}
              fallback={s.provider === "anthropic" ? data.anthropic_defaults[data.anthropic_defaults.length - 1] : ""}
              onChange={setNightlyModel}
            />
          </label>
          <p class="sub">
            {models.length
              ? `${models.length} model${models.length === 1 ? "" : "s"} offered by this key.`
              : "Connect above to pick from the models your key can use."}{" "}
            A small, cheap model is enough for quick jobs.
          </p>
          <label class="field">
            <span>Most tokens one answer may use</span>
            <input
              id="ai-token-budget"
              class="mono"
              inputMode="numeric"
              value={tokenBudget}
              onInput={(e) => setTokenBudget(e.currentTarget.value)}
              autoComplete="off"
            />
          </label>
          <label class="check">
            <input
              type="checkbox"
              checked={nightly}
              onChange={(e) => setNightly(e.currentTarget.checked)}
            />
            <span>
              Morning summary{" "}
              <span class="sub">
                one short message each day with what happened and what needs you.
              </span>
            </span>
          </label>
          <label class="field">
            <span>Send it at</span>
            <input
              id="ai-morning-time"
              type="time"
              class="mono"
              value={morningTime}
              onInput={(e) => setMorningTime(e.currentTarget.value)}
            />
          </label>
          <div class="btn-row">
            <button class="btn" type="submit" disabled={saveAct.busy}>
              Save
            </button>
            <button
              type="button"
              class="btn secondary"
              disabled={sendAct.busy}
              onClick={() => void sendNow()}
            >
              {sendAct.busy ? "Sending…" : "Send one now"}
            </button>
            <button
              type="button"
              class="btn secondary"
              disabled={testBusy || (!connected && !apiKey.trim())}
              onClick={() => void runTest()}
            >
              {testBusy ? "Testing…" : "Test"}
            </button>
          </div>
          <p class="sub">Test sends one tiny request to the first model.</p>
          {needsConnect && (
            <p class="sub">Connect first to apply the changed provider, endpoint or key before saving models.</p>
          )}
        </form>
        <Status error={saveAct.error} note={saveAct.note} />
        <Status error={sendAct.error} note={sendAct.note} />
        <Status error={testError} note={testNote} />
      </section>

      <UsePanel use={data.use} reload={reload} />
    </div>
  );
}

const tokens = (n: number) => (n >= 1e6 ? `${(n / 1e6).toFixed(1)} million` : n >= 1000 ? `${Math.round(n / 1000)} thousand` : String(n));

/** Which parts of the app use AI, what each sends, what it used this month, and the monthly limit. */
function UsePanel({ use, reload }: { use: Use; reload: () => Promise<void> }) {
  const [limit, setLimit] = useState(use.limit ? String(use.limit / 1e6) : "");
  const act = usePartAction(reload);
  useEffect(() => setLimit(use.limit ? String(use.limit / 1e6) : ""), [use.limit]);
  const off = use.areas.filter((a) => !a.on).map((a) => a.key);
  const save = (body: { limit?: number; off?: string[] }) => act.run(() => op("ai.save_use", { limit: use.limit, off, ...body }), () => "Saved.");
  return (
    <section aria-labelledby="ai-use">
      <h2 id="ai-use">Where AI is used</h2>
      <ul class="rows">
        {use.areas.map((a) => (
          <li key={a.key}>
            <span class="two">
              <strong>{a.name}</strong>
              <small>{a.sends}</small>
              <small>{a.calls ? `${tokens(a.tokens)} tokens this month` : "Not used this month"}</small>
            </span>
            {a.key !== "nightly" && (
              <label class="check">
                <input type="checkbox" checked={a.on} disabled={act.busy} onChange={(e) => void save({ off: e.currentTarget.checked ? off.filter((k) => k !== a.key) : [...off, a.key] })} />
                <span>On<span class="sr-only"> for {a.name}</span></span>
              </label>
            )}
          </li>
        ))}
      </ul>
      <form class="net-form" onSubmit={(e) => (e.preventDefault(), void save({ limit: Math.round(Number(limit || 0) * 1e6) }))}>
        <label class="field">
          <span>Monthly limit, in millions of tokens</span>
          <input id="ai-limit" type="number" min="0" max="10000" step="any" inputMode="decimal" placeholder="No limit" value={limit} onInput={(e) => setLimit(e.currentTarget.value)} />
        </label>
        <p class="sub">Used this month: {tokens(use.used)}{use.limit ? ` of ${tokens(use.limit)}` : ""}. At the limit, AI stops until next month; everything else keeps working.</p>
        <div class="btn-row"><button class="btn" type="submit" disabled={act.busy}>Save limit</button></div>
      </form>
      <Status error={act.error} note={act.note} />
    </section>
  );
}

function ModelField(props: {
  id: string;
  value: string;
  models: string[];
  fallback: string;
  onChange: (v: string) => void;
}) {
  if (props.models.length) {
    const offered = !props.value || props.models.includes(props.value);
    return (
      <select
        id={props.id}
        class="mono"
        value={props.value || props.fallback || props.models[0]}
        onChange={(e) => props.onChange(e.currentTarget.value)}
      >
        {!offered && <option value={props.value}>{props.value} (not offered by this key)</option>}
        {props.models.map((m) => (
          <option key={m} value={m}>
            {m}
          </option>
        ))}
      </select>
    );
  }
  return (
    <input
      id={props.id}
      class="mono"
      value={props.value}
      onInput={(e) => props.onChange(e.currentTarget.value)}
      autoComplete="off"
      spellcheck={false}
      placeholder={props.fallback || "Connect above to choose from a list"}
    />
  );
}
