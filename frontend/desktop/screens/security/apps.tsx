// Connected apps: what each app may do, making a token once, and revoking one.
import { useEffect, useState } from "preact/hooks";
import { call, read } from "../../../src/api";
import "./security.css";
import { ago } from "../../../src/format";
import { ask } from "../../../src/modal";
import { serverNow, useDevices, useTick } from "../../../src/store";
import type { Device } from "../../../src/types";
import { CopyButton, ErrorLine, Loading, rowKeys, useMenu, usePartRun } from "./ui";

type AppScope = "look" | "exit" | "manage";
export type AppTokenRow = {
  id: string;
  name: string;
  created: number;
  expires: number;
  last_used: number;
  last_ip: string;
  scope: AppScope;
  device: string;
};
export type AppTokensView = { tokens: AppTokenRow[]; totp_enabled: boolean; max_tokens: number };
type NewToken = { name: string; token: string };

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

function dateText(ts: number): string {
  if (!ts) return "";
  const d = new Date(ts * 1000);
  return `${d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`;
}

function deviceName(devices: Device[], vpnName: string): string {
  return devices.find((d) => d.vpn?.name === vpnName)?.name || vpnName;
}

function ConnectAppDialog({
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
  const act = usePartRun(undefined, false);
  const { devices } = useDevices();
  const [name, setName] = useState("");
  const [expires, setExpires] = useState(90);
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
      call<{ token: string; app: AppTokenRow }>("app_tokens.create", {
        name,
        expires_days: expires,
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
      <div class="se-form">
        <strong>Token for {made.name}</strong>
        <p class="dk-muted">
          Copy this token into the app now. <strong>It is shown only once</strong> and OpsDesk stores only a one-way
          hash of it.
        </p>
        <p class="se-token">{made.token}</p>
        <div class="dk-actions">
          <CopyButton text={made.token} label="Copy" primary />
          <button type="button" class="dk-btn" onClick={() => close()}>
            I have copied it
          </button>
        </div>
      </div>
    );
  }

  return (
    <>
      {act.error && <p class="dk-err" role="alert">{act.error}</p>}
      <form class="dk-form" onSubmit={(e) => void create(e)}>
        <fieldset class="se-choices">
          <legend>What may it do?</legend>
          <label class="se-choice">
            <input type="radio" name="se-app-scope" checked={scope === "look"} onChange={() => setScope("look")} />
            <span>
              <strong>Only look</strong>
              <small>Health, open alerts, which devices are online and exit nodes.</small>
            </span>
          </label>
          <label class="se-choice">
            <input type="radio" name="se-app-scope" checked={scope === "exit"} onChange={() => setScope("exit")} />
            <span>
              <strong>Also choose the exit node</strong>
              <small>For one device, and only from that device.</small>
            </span>
          </label>
          <label class={`se-choice${!totpEnabled ? " se-off" : ""}`}>
            <input
              type="radio"
              name="se-app-scope"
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
              {!totpEnabled && <small class="se-warn">Turn on two-factor sign-in to use this.</small>}
            </span>
          </label>
        </fieldset>

        {scope !== "look" && (
          <label class="dk-field">
            <span>Which device?</span>
            <select class="se-select" value={device} onChange={(e) => setDevice(e.currentTarget.value)}>
              <option value="">Choose a device</option>
              {deviceOptions.map((d) => (
                <option key={d.id} value={d.vpn?.name}>
                  {d.name}
                </option>
              ))}
            </select>
          </label>
        )}

        <label class="dk-field">
          <span>App name</span>
          <input
            type="text"
            placeholder="e.g. Work laptop tray"
            value={name}
            autoFocus
            onInput={(e) => setName(e.currentTarget.value)}
            required
          />
        </label>
        <label class="dk-field">
          <span>Expires after</span>
          <select class="se-select" value={String(expires)} onChange={(e) => setExpires(Number(e.currentTarget.value))}>
            <option value="30">30 days</option>
            <option value="90">90 days</option>
            <option value="365">1 year</option>
          </select>
        </label>
        <label class="dk-field">
          <span>Admin password</span>
          <input
            type="password"
            autoComplete="current-password"
            value={password}
            onInput={(e) => setPassword(e.currentTarget.value)}
            required
          />
        </label>
        {totpEnabled && (
          <label class="dk-field">
            <span>Two-factor code</span>
            <input
              autoComplete="one-time-code"
              maxLength={19}
              value={code}
              onInput={(e) => setCode(e.currentTarget.value)}
              required
            />
          </label>
        )}
        <div class="dk-actions">
          <button
            type="submit"
            class="dk-btn primary"
            disabled={
              act.busy ||
              !name.trim() ||
              !password ||
              (scope !== "look" && !device) ||
              (scope === "manage" && !totpEnabled) ||
              (totpEnabled && !code.trim())
            }
          >
            {act.busy ? "Working…" : "Create token"}
          </button>
        </div>
        <p class="dk-muted">Up to {max} connected apps.</p>
      </form>
    </>
  );
}

function RevokeDialog({ t, act, close }: { t: AppTokenRow; act: ReturnType<typeof usePartRun>; close: () => void }) {
  async function revoke() {
    const r = await act.run(
      () => call("app_tokens.revoke", { id: t.id }),
      () => `Revoked ${t.name}.`,
    );
    if (r !== undefined) close();
  }

  return (
    <>
      <p class="dk-muted">{t.name} will lose access right away and any open stream closes within a few seconds.</p>
      {act.error && <p class="dk-err" role="alert">{act.error}</p>}
      <div class="dk-actions">
        <button type="button" class="dk-btn danger" disabled={act.busy} onClick={() => void revoke()}>
          {act.busy ? "Working…" : "Revoke"}
        </button>
        <button type="button" class="dk-btn" disabled={act.busy} onClick={() => close()}>
          Cancel
        </button>
      </div>
    </>
  );
}

function RevokeAllDialog({ act, close }: { act: ReturnType<typeof usePartRun>; close: () => void }) {
  async function revokeAll() {
    const r = await act.run(
      () => call("app_tokens.revoke_all"),
      () => "Revoked every connected app.",
    );
    if (r !== undefined) close();
  }

  return (
    <>
      <p class="dk-muted">Every connected app will lose access right away. This cannot be undone.</p>
      {act.error && <p class="dk-err" role="alert">{act.error}</p>}
      <div class="dk-actions">
        <button type="button" class="dk-btn danger" disabled={act.busy} onClick={() => void revokeAll()}>
          {act.busy ? "Working…" : "Revoke every app"}
        </button>
        <button type="button" class="dk-btn" disabled={act.busy} onClick={() => close()}>
          Cancel
        </button>
      </div>
    </>
  );
}

/** The token window over a machine's page, with that device (and what it is for) already chosen. */
export async function connectDevice(initialDevice: string, initialScope: AppScope) {
  const data = await read<AppTokensView>("app_tokens.list");
  await ask<NewToken>("Connect an app", (close, setLocked) => (
    <ConnectAppDialog
      totpEnabled={data.totp_enabled}
      max={data.max_tokens}
      initialDevice={initialDevice}
      initialScope={initialScope}
      close={close}
      setLocked={setLocked}
    />
  ));
}

export function ConnectedAppsPane({
  data,
  error,
  reload,
  openConnect,
  onConnectHandled,
}: {
  data: AppTokensView | null;
  error: string;
  reload: () => Promise<void>;
  openConnect?: boolean;
  onConnectHandled?: () => void;
}) {
  const act = usePartRun(reload);
  const { devices } = useDevices();
  const menu = useMenu();
  useTick(30);

  async function connect() {
    await ask<NewToken>("Connect an app", (close, setLocked) => (
      <ConnectAppDialog
        totpEnabled={!!data?.totp_enabled}
        max={data?.max_tokens ?? 10}
        initialDevice=""
        initialScope="look"
        close={close}
        setLocked={setLocked}
      />
    ));
    void reload();
  }

  useEffect(() => {
    if (!openConnect) return;
    if (data) {
      onConnectHandled?.();
      void connect();
    } else if (error) {
      onConnectHandled?.();
    }
  }, [openConnect, data, error]);

  function confirmRevoke(t: AppTokenRow) {
    void ask<void>(`Revoke ${t.name}?`, (close) => <RevokeDialog t={t} act={act} close={() => close()} />);
  }

  function confirmRevokeAll() {
    void ask<void>("Revoke every connected app?", (close) => (
      <RevokeAllDialog act={act} close={() => close()} />
    ));
  }

  function scopeText(t: AppTokenRow): string {
    if (t.scope === "exit") return `Exit node: ${deviceName(devices, t.device)}`;
    if (t.scope === "manage") return `Manages: ${deviceName(devices, t.device)}${data?.totp_enabled ? "" : ". Off until two-factor is on"}`;
    return "Only looks";
  }

  if (!data && !error) {
    return (
      <section class="se-pane" aria-labelledby="se-apps">
        <div class="se-panehead">
          <h2 id="se-apps">Connected apps</h2>
        </div>
        <Loading />
      </section>
    );
  }

  return (
    <section class="se-pane" aria-labelledby="se-apps">
      <div class="se-panehead">
        <h2 id="se-apps">Connected apps</h2>
        <span class="se-spacer" />
        <button type="button" class="dk-btn primary" disabled={!data} onClick={() => void connect()}>
          Connect an app
        </button>
        {data && data.tokens.length > 0 && (
          <button type="button" class="dk-btn danger" disabled={act.busy} onClick={confirmRevokeAll}>
            Revoke every app
          </button>
        )}
      </div>
      <p class="se-note">Choose what each app may do.</p>
      {error && <ErrorLine text={error} retry={() => void reload()} />}
      {act.error && <p class="se-errline" role="alert">{act.error}</p>}
      {act.note && <p class="se-okline" role="status">{act.note}</p>}
      {data && data.tokens.length > 0 ? (
        <div class="se-rows" data-se-rows role="list" aria-label="Connected apps">
          {data.tokens.map((t) => {
            const soon = t.expires - serverNow() < 14 * 86400;
            return (
              <div
                key={t.id}
                class="se-row"
                data-se-row
                role="listitem"
                tabIndex={0}
                onKeyDown={(e) => rowKeys(e, { remove: () => confirmRevoke(t) })}
                onContextMenu={(e) => menu.open(e, [{ label: "Revoke", run: () => confirmRevoke(t), danger: true }], t.name)}
              >
                <div class="se-rowmain">
                  <strong class="se-name">{t.name}</strong>
                  <small class="se-detail">{scopeText(t)}</small>
                  <small class="se-detail">
                    {t.last_used ? (
                      <>
                        Last used {ago(t.last_used)}
                      </>
                    ) : (
                      "Never used"
                    )}
                  </small>
                  <small class={soon ? "se-detail se-warn" : "se-detail"}>Ends {dateText(t.expires)}</small>
                </div>
                <div class="se-rowacts">
                  <button type="button" class="dk-btn" disabled={act.busy} onClick={() => confirmRevoke(t)}>
                    Revoke
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      ) : data ? (
        <p class="se-empty">No connected apps yet. Up to {data.max_tokens} can be added.</p>
      ) : null}
      {menu.node}
    </section>
  );
}
