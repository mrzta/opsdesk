// Connected apps: choose what an app may look at or change, and which device it belongs to.
import { useState } from "preact/hooks";
import { read } from "../../api";
import { ago } from "../../format";
import { ask } from "../../modal";
import { usePlus } from "../../plus";
import { serverNow, useDevices, useTick } from "../../store";
import type { Device } from "../../types";
import { Empty } from "../../ui";
import { op } from "../network/common";
import { stamp, useLoader, usePartAction } from "./common";
import { CopyButton, type PartAction } from "./security-dialogs";

type AppScope = "look" | "exit" | "manage";

type AppTokenRow = {
  id: string;
  name: string;
  created: number;
  expires: number;
  last_used: number;
  last_ip: string;
  scope: AppScope;
  device: string;
};
type AppTokensView = {
  tokens: AppTokenRow[];
  totp_enabled: boolean;
  max_tokens: number;
};
type NewToken = { name: string; token: string };
type ConnectOptions = {
  initialDevice?: string;
  initialScope?: AppScope;
  totpEnabled?: boolean;
  max?: number;
  onDone?: () => void;
};

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

function dateText(ts: number): string {
  if (!ts) return "";
  const d = new Date(ts * 1000);
  return `${d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`;
}

/** A token belongs to a VPN name, which is not always the name shown for the device. */
function deviceName(devices: Device[], vpnName: string): string {
  return devices.find((d) => d.vpn?.name === vpnName)?.name || vpnName;
}

function ConnectAppWindow({
  totpEnabled,
  max,
  initialDevice,
  initialScope,
  close,
  setLocked,
}: {
  totpEnabled: boolean;
  max: number;
  initialDevice: string;
  initialScope: AppScope;
  close: () => void;
  setLocked: (on: boolean) => void;
}) {
  const act = usePartAction(undefined, false);
  const { devices } = useDevices();
  const [name, setName] = useState("");
  const [days, setDays] = useState(90);
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [scope, setScope] = useState<AppScope>(initialScope);
  const [device, setDevice] = useState(initialDevice);
  const [made, setMade] = useState<NewToken | null>(null);

  // Servers are left out: sending their own traffic elsewhere would cut off what they host.
  const deviceOptions = devices
    .filter((d) => d.vpn && !d.managed)
    .sort((a, b) => a.name.localeCompare(b.name));

  async function create(e: Event) {
    e.preventDefault();
    if (scope === "manage" && !totpEnabled) return;
    setLocked(true);
    const r = await act.run(() =>
      op<{ token: string; app: AppTokenRow }>("app_tokens.create", {
        name,
        expires_days: days,
        password,
        code,
        scope,
        device: scope === "look" ? "" : device,
      }),
    );
    if (r) {
      setMade({ name: r.app.name, token: r.token });
    } else {
      setLocked(false);
    }
  }

  if (made) {
    return (
      <div class="secret">
        <strong>Token for {made.name}</strong>
        <p class="muted">
          Copy this token into the app now. <strong>It is shown only once</strong> and OpsDesk stores only a one-way
          hash of it.
        </p>
        <p class="mono select">{made.token}</p>
        <div class="btn-row">
          <CopyButton text={made.token} label="Copy" primary />
          <button type="button" class="btn secondary" onClick={() => close()}>
            I have copied it
          </button>
        </div>
      </div>
    );
  }

  return (
    <>
      {act.error && <p class="error" role="alert">{act.error}</p>}
      <form class="net-form app-connect-form" onSubmit={create}>
        <fieldset class="app-scope-list">
          <legend>What may it do?</legend>
          <label class="app-choice">
            <input
              type="radio"
              name="app-scope"
              checked={scope === "look"}
              onChange={() => setScope("look")}
            />
            <span>
              <strong>Only look</strong>
              <small>Health, open alerts, which devices are online and exit nodes.</small>
            </span>
          </label>
          <label class="app-choice">
            <input
              type="radio"
              name="app-scope"
              checked={scope === "exit"}
              onChange={() => setScope("exit")}
            />
            <span>
              <strong>Also choose the exit node</strong>
              <small>For one device, and only from that device.</small>
            </span>
          </label>
          <label class={`app-choice${!totpEnabled ? " disabled" : ""}`}>
              <input
                type="radio"
                name="app-scope"
                checked={scope === "manage"}
                disabled={!totpEnabled}
                onChange={() => setScope("manage")}
              />
              <span>
                <strong>Manage a Windows PC</strong>
                <small>Terminal, files, restart and history for that PC.</small>
                <small>
                  Whoever has this token <strong>and is on that PC's VPN address</strong> can act as that PC's app.
                  Whoever controls OpsDesk can control the PC.
                </small>
                {!totpEnabled && <small class="warn-text">Turn on two-factor sign-in to use this.</small>}
              </span>
          </label>
        </fieldset>

        {scope !== "look" && (
          <label class="field">
            <span>Which device?</span>
            <select value={device} onChange={(e) => setDevice(e.currentTarget.value)}>
              <option value="">Choose a device</option>
              {deviceOptions.map((d) => (
                <option key={d.id} value={d.vpn?.name}>{d.name}</option>
              ))}
            </select>
          </label>
        )}

        <label class="field">
          <span>App name</span>
          <input
            id="app-tok-name"
            autofocus
            type="text"
            placeholder="e.g. Work laptop tray"
            value={name}
            onInput={(e) => setName(e.currentTarget.value)}
            required
          />
        </label>
        <label class="field">
          <span>Expires after</span>
          <select
            id="app-tok-days"
            value={String(days)}
            onChange={(e) => setDays(Number(e.currentTarget.value))}
          >
            <option value="30">30 days</option>
            <option value="90">90 days</option>
            <option value="365">1 year</option>
          </select>
        </label>
        <label class="field">
          <span>Admin password</span>
          <input
            id="app-tok-pw"
            type="password"
            autoComplete="current-password"
            value={password}
            onInput={(e) => setPassword(e.currentTarget.value)}
            required
          />
        </label>
        {totpEnabled && (
          <label class="field">
            <span>Two-factor code</span>
            <input
              id="app-tok-code"
              autoComplete="one-time-code"
              maxLength={19}
              value={code}
              onInput={(e) => setCode(e.currentTarget.value)}
              required
            />
          </label>
        )}
        <div class="btn-row">
          <button
            class="btn"
            type="submit"
            disabled={
              act.busy ||
              !name.trim() ||
              !password ||
              (scope !== "look" && !device) ||
              (scope === "manage" && !totpEnabled) ||
              (totpEnabled && !code.trim())
            }
          >
            Create token
          </button>
        </div>
        <p class="sub">Up to {max} connected apps.</p>
      </form>
    </>
  );
}

export async function openConnectAppWindow(options: ConnectOptions = {}) {
  let totpEnabled = options.totpEnabled;
  let max = options.max;
  if (totpEnabled === undefined || max === undefined) {
    try {
      const data = await read<AppTokensView>("app_tokens.list");
      if (totpEnabled === undefined) totpEnabled = data.totp_enabled;
      if (max === undefined) max = data.max_tokens;
    } catch {
      totpEnabled = totpEnabled ?? false;
      max = max ?? 10;
    }
  }
  await ask<NewToken>("Connect an app", (close, setLocked) => (
    <ConnectAppWindow
      totpEnabled={totpEnabled ?? false}
      max={max ?? 10}
      initialDevice={options.initialDevice ?? ""}
      initialScope={options.initialScope ?? "look"}
      close={close}
      setLocked={setLocked}
    />
  ));
  options.onDone?.();
}

function RevokeWindow({ t, act, close }: { t: AppTokenRow; act: PartAction; close: () => void }) {
  async function revoke() {
    const r = await act.run(
      () => op("app_tokens.revoke", { id: t.id }),
      () => `Revoked ${t.name}.`,
    );
    if (r) close();
  }

  return (
    <>
      <p class="muted">{t.name} will lose access right away and any open stream closes within a few seconds.</p>
      {act.error && <p class="error" role="alert">{act.error}</p>}
      <div class="btn-row">
        <button type="button" class="btn" disabled={act.busy} onClick={() => void revoke()}>
          {act.busy ? "Working…" : "Revoke"}
        </button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={() => close()}>
          Cancel
        </button>
      </div>
    </>
  );
}

function RevokeAllWindow({ act, close }: { act: PartAction; close: () => void }) {
  async function revokeAll() {
    const r = await act.run(
      () => op("app_tokens.revoke_all"),
      () => "Revoked every connected app.",
    );
    if (r) close();
  }

  return (
    <>
      <p class="muted">Every connected app will lose access right away. This cannot be undone.</p>
      {act.error && <p class="error" role="alert">{act.error}</p>}
      <div class="btn-row">
        <button type="button" class="btn" disabled={act.busy} onClick={() => void revokeAll()}>
          {act.busy ? "Working…" : "Revoke every app"}
        </button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={() => close()}>
          Cancel
        </button>
      </div>
    </>
  );
}

export function ConnectedAppsSection({ totpEnabled: totpOn }: { totpEnabled?: boolean }) {
  const { data, error, reload } = useLoader<AppTokensView>(() => read<AppTokensView>("app_tokens.list"), []);
  const { devices } = useDevices();
  const act = usePartAction(reload);
  useTick(30);

  async function connect() {
    await openConnectAppWindow({
      totpEnabled: totpOn ?? !!data?.totp_enabled,
      max: data?.max_tokens ?? 10,
      onDone: () => void reload(),
    });
  }

  usePlus(() => (data && data.tokens.length > 0 ? [{ label: "Connected app", run: () => void connect() }] : []));

  function confirmRevoke(t: AppTokenRow) {
    void ask<void>(`Revoke ${t.name}?`, (close) => <RevokeWindow t={t} act={act} close={() => close()} />);
  }

  function confirmRevokeAll() {
    void ask<void>("Revoke every connected app?", (close) => (
      <RevokeAllWindow act={act} close={() => close()} />
    ));
  }

  function scopeText(t: AppTokenRow): string {
    if (t.scope === "exit") return `Exit node: ${deviceName(devices, t.device)}`;
    if (t.scope === "manage") return `Manages: ${deviceName(devices, t.device)}${data?.totp_enabled ? "" : ". Off until two-factor is on"}`;
    return "Only looks";
  }

  return (
    <section class="pn" aria-labelledby="sec-apps">
      <div class="pn-h">
        <h2 id="sec-apps">Connected apps</h2>
        {data && data.tokens.length > 0 && (
          <button type="button" class="bt" disabled={act.busy} onClick={confirmRevokeAll}>
            Revoke every app
          </button>
        )}
      </div>
      <div class="pb sec-panel">
        <p class="s">Choose what each app may do.</p>
        {(error || act.error) && <p class="error" role="alert">{error || act.error}</p>}
        {act.note && <p class="ok-note" role="status">{act.note}</p>}
        {data && data.tokens.length > 0 ? (
          <ul class="sec-list" aria-label="Connected apps">
            {data.tokens.map((t) => {
              const soon = t.expires - serverNow() < 14 * 86400;
              return (
                <li key={t.id}>
                  <span class="two">
                    <strong>{t.name}</strong>
                    <small>{scopeText(t)}</small>
                    <small>
                      {t.last_used ? (
                        <>
                          Last used <span title={stamp(t.last_used)}>{ago(t.last_used)}</span>
                        </>
                      ) : (
                        "Never used"
                      )}
                    </small>
                    <small class={soon ? "warn-text" : undefined}>Ends {dateText(t.expires)}</small>
                  </span>
                  <button type="button" class="bt" disabled={act.busy} onClick={() => confirmRevoke(t)}>
                    Revoke
                  </button>
                </li>
              );
            })}
          </ul>
        ) : data ? (
          <Empty
            title="No connected apps yet"
            action={
              <button type="button" class="btn" data-plus="Connected app" onClick={() => void connect()}>
                Connect an app
              </button>
            }
          />
        ) : null}
      </div>
    </section>
  );
}
