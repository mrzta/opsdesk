// Security: signing in, signed-in browsers, connected apps and container hardening.
import { read } from "../../api";
import { ago } from "../../format";
import { ask } from "../../modal";
import { useSettings } from "../../settings-store";
import { useTick } from "../../store";
import { Empty, Skeleton } from "../../ui";
import { Pill } from "../network/common";
import { Crumb, stamp, useLoader, usePartAction } from "./common";
import { ConnectedAppsSection } from "./security-apps";
import {
  AddPasskeyWindow,
  ChangePasswordForm,
  CopyButton,
  Disable2faWindow,
  NewRecoveryCodesWindow,
  RemovePasskeyWindow,
  type PartAction,
  Setup2faWindow,
  SignOutWindow,
} from "./security-dialogs";

type SessionRow = {
  browser: string;
  agent: string;
  ip: string;
  created: number;
  seen: number;
  current: boolean;
};
type View = {
  totp_enabled: boolean;
  recovery_left: number;
  setup_pending: boolean;
  sessions: SessionRow[];
  passkeys: PasskeyRow[];
  passkeys_why: string;
  passkeys_at: string;
};
type PasskeyRow = {
  id: string;
  name: string;
  created: number;
  last_used: number;
};

const LOCKED_OUT_CMD = "docker exec opsdesk opsdesk-vpn-passwd --disable-2fa";

function SigningInSection({ data, act }: { data: View; act: PartAction }) {
  const codesLeft = data.recovery_left;
  const warn = data.totp_enabled && codesLeft <= 2;
  const stateText = data.totp_enabled
    ? `On, ${codesLeft} recovery code${codesLeft === 1 ? "" : "s"} left`
    : "No 2FA";

  function openChangePassword() {
    act.clear();
    void ask("Change password", () => <ChangePasswordForm totpEnabled={data.totp_enabled} />);
  }

  function openNewCodes() {
    act.clear();
    void ask<void>("New recovery codes", (close, setLocked) => (
      <NewRecoveryCodesWindow act={act} close={() => close()} setLocked={setLocked} />
    ));
  }

  function openDisable() {
    act.clear();
    void ask<void>("Turn off two-factor sign-in?", (close) => (
      <Disable2faWindow act={act} close={() => close()} />
    ));
  }

  function openSetup() {
    act.clear();
    void ask<void>("Set up two-factor", (close, setLocked) => (
      <Setup2faWindow
        act={act}
        close={() => close()}
        setLocked={setLocked}
        pending={data.setup_pending}
      />
    ));
  }

  return (
    <section class="pn" aria-labelledby="sec-signin">
      <div class="pn-h">
        <h2 id="sec-signin">Signing in</h2>
      </div>
      <div class="pb sec-panel">
        <div class="sec-row">
          <div class="who">
            <strong>Password</strong>
            <span class="sub">Changing it signs out every browser.</span>
          </div>
          <div class="btn-row sec-acts">
            <button type="button" class="btn secondary" onClick={openChangePassword}>
              Change password
            </button>
          </div>
        </div>
        <div class="sec-row">
          <div class="who">
            <strong>Two-factor</strong>
            <span class={warn ? "sub warn-text" : "sub"}>{stateText}</span>
          </div>
          <div class="btn-row sec-acts">
            {data.totp_enabled ? (
              <>
                <button type="button" class="btn secondary" onClick={openNewCodes}>
                  New recovery codes
                </button>
                <button type="button" class="btn secondary" onClick={openDisable}>
                  Turn off
                </button>
              </>
            ) : (
              <button type="button" class="btn secondary" onClick={openSetup}>
                Set up
              </button>
            )}
          </div>
        </div>
        <details class="sec-locked">
          <summary>Locked out?</summary>
          <div class="sec-cmd">
            <p class="sub">On the server, run:</p>
            <code class="cmd">{LOCKED_OUT_CMD}</code>
            <div class="btn-row">
              <CopyButton text={LOCKED_OUT_CMD} label="Copy command" />
            </div>
          </div>
        </details>
      </div>
    </section>
  );
}

function PasskeysSection({ data, act }: { data: View; act: PartAction }) {
  function openAdd() {
    act.clear();
    void ask<void>("Add a passkey", (close, setLocked) => (
      <AddPasskeyWindow
        act={act}
        close={() => close()}
        setLocked={setLocked}
        totpEnabled={data.totp_enabled}
      />
    ));
  }

  function openRemove(id: string) {
    act.clear();
    void ask<void>("Remove passkey?", (close) => (
      <RemovePasskeyWindow act={act} close={() => close()} id={id} totpEnabled={data.totp_enabled} />
    ));
  }

  const count = data.passkeys.length;
  const elsewhere = !!data.passkeys_at && data.passkeys_at !== location.origin;
  return (
    <section class="pn" aria-labelledby="sec-passkeys">
      <div class="pn-h">
        <h2 id="sec-passkeys">Passkeys</h2>
      </div>
      <div class="pb sec-panel">
        <div class="sec-row">
          <div class="who">
            <span class="sub">
              {data.passkeys_why
                ? data.passkeys_why
                : count
                  ? `${count} passkey${count === 1 ? "" : "s"}`
                  : "None. Sign in with your fingerprint, face or PIN."}
            </span>
          </div>
          {elsewhere ? (
            <a href={`${data.passkeys_at}/app/settings/security`}>Add one at {data.passkeys_at.replace("https://", "")}</a>
          ) : (
            !data.passkeys_why && (
              <div class="btn-row sec-acts">
                <button type="button" class="btn secondary" onClick={openAdd}>
                  Add a passkey
                </button>
              </div>
            )
          )}
        </div>
      </div>
      {!!count && (
        <ul class="sec-list" aria-label="Passkeys">
          {data.passkeys.map((passkey) => (
            <li key={passkey.id}>
              <span class="two">
                <strong>{passkey.name}</strong>
                <small>
                  Added <span title={stamp(passkey.created)}>{ago(passkey.created)}</span>
                  {" · "}Last used {passkey.last_used ? ago(passkey.last_used) : "never"}
                </small>
              </span>
              <button type="button" class="bt" aria-label={`Remove ${passkey.name}`} onClick={() => openRemove(passkey.id)}>
                Remove
              </button>
            </li>
          ))}
        </ul>
      )}
      {count === 1 && !data.passkeys_why && (
        <div class="pb">
          <p class="sub">Add a second one on another device, in case you lose this one. Your password always works too.</p>
        </div>
      )}
    </section>
  );
}

function SessionsSection({ sessions, signOut }: { sessions: SessionRow[]; signOut: PartAction }) {
  function openSignOut() {
    signOut.clear();
    void ask<void>("Sign out everywhere?", (close) => <SignOutWindow act={signOut} close={() => close()} />);
  }

  return (
    <section class="pn" aria-labelledby="sec-sessions">
      <div class="pn-h">
        <h2 id="sec-sessions">Signed-in browsers</h2>
        <button type="button" class="bt" disabled={signOut.busy} onClick={openSignOut}>
          Sign out everywhere
        </button>
      </div>
      {sessions.length ? (
        <ul class="sec-list" aria-label="Signed-in browsers">
          {sessions.map((s) => (
            <li key={`${s.created}|${s.ip}|${s.agent}`}>
              <span class="two">
                <strong class="sec-browser">
                  {s.browser}
                  {s.current && <span class="pill tone-ok">This browser</span>}
                </strong>
                <small class="mono">{s.ip}</small>
                <small>
                  Signed in <span title={stamp(s.created)}>{ago(s.created)}</span> · last seen{" "}
                  <span title={stamp(s.seen)}>{ago(s.seen)}</span>
                </small>
              </span>
            </li>
          ))}
        </ul>
      ) : (
        <div class="pb">
          <Empty title="No sign-ins listed yet" />
        </div>
      )}
      <div class="pn-foot">
        <a href="/app/activity?cat=access">Past sign-ins →</a>
      </div>
    </section>
  );
}

export function SecurityView() {
  const { settings } = useSettings();
  const summary = settings?.parts.find((p) => p.id === "security")?.state;
  const { data, error, reload } = useLoader<View>(() => read<View>("security.view"), []);
  const act = usePartAction(reload);
  const signOut = usePartAction(undefined, false);
  useTick(30);

  return (
    <>
      <Crumb here="Signing in" />
      <div class="section-head">
        <h2 class="ph-section">Signing in</h2>
        {summary && <Pill state={summary} />}
      </div>
      {(error || act.error || signOut.error) && (
        <p class="error" role="alert">
          {error || act.error || signOut.error}
        </p>
      )}
      {act.note && (
        <p class="ok-note" role="status">
          {act.note}
        </p>
      )}
      {!data && !error && <Skeleton />}
      {data && (
        <div class="sec-grid">
          <div class="sec-col">
            <SigningInSection data={data} act={act} />
            <PasskeysSection data={data} act={act} />
            <SessionsSection sessions={data.sessions} signOut={signOut} />
          </div>
          <div class="sec-col">
            <ConnectedAppsSection totpEnabled={data.totp_enabled} />
            <p><a href="/app/updates/security">Security: check-ups and OpsDesk's own hardening</a></p>
          </div>
        </div>
      )}
    </>
  );
}
