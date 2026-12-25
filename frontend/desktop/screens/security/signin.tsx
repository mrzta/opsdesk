// Signing in, passkeys and signed-in browsers: the parts of the Security settings page.
import { useEffect } from "preact/hooks";
import { ago } from "../../../src/format";
import { ask } from "../../../src/modal";
import { noPasskeys } from "../../../src/passkey";
import { useTick } from "../../../src/store";
import { openPage } from "../../nav";
import { AddPasskeyDialog, RemovePasskeyDialog, SignOutDialog } from "./signin-dialogs";
import { ChangePasswordForm, Disable2faDialog, NewRecoveryCodesDialog, Setup2faDialog } from "./password-dialogs";
import { CopyButton, rowKeys, stamp, useMenu, type PartRun } from "./ui";
import { copyText } from "../../../src/crash";

export type SessionRow = {
  browser: string;
  agent: string;
  ip: string;
  created: number;
  seen: number;
  current: boolean;
};
export type PasskeyRow = { id: string; name: string; created: number; last_used: number };
export type SecurityView = {
  totp_enabled: boolean;
  recovery_left: number;
  setup_pending: boolean;
  sessions: SessionRow[];
  passkeys: PasskeyRow[];
  passkeys_why: string;
  passkeys_at: string;
};

const LOCKED_OUT_CMD = "docker exec opsdesk opsdesk-vpn-passwd --disable-2fa";

export function SignInPane({ data, act }: { data: SecurityView; act: PartRun }) {
  useTick(30);
  const menu = useMenu();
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
      <NewRecoveryCodesDialog act={act} close={() => close()} setLocked={setLocked} />
    ));
  }

  function openDisable() {
    act.clear();
    void ask<void>("Turn off two-factor sign-in?", (close) => (
      <Disable2faDialog act={act} close={() => close()} />
    ));
  }

  function openSetup() {
    act.clear();
    void ask<void>("Set up two-factor", (close, setLocked) => (
      <Setup2faDialog act={act} close={() => close()} setLocked={setLocked} pending={data.setup_pending} />
    ));
  }

  return (
    <section class="se-pane" aria-labelledby="se-signin">
      <div class="se-panehead">
        <h2 id="se-signin">Signing in</h2>
      </div>
      {act.error && <p class="se-errline" role="alert">{act.error}</p>}
      {act.note && <p class="se-okline" role="status">{act.note}</p>}
      <div class="se-rows">
        <div
          class="se-row"
          data-se-row
          tabIndex={0}
          onKeyDown={(e) => rowKeys(e, { open: openChangePassword })}
          onContextMenu={(e) => menu.open(e, [{ label: "Change password", run: openChangePassword }], "Password")}
        >
          <div class="se-rowmain">
            <strong>Password</strong>
            <span class="se-detail">Changing it signs out every browser.</span>
          </div>
          <div class="se-rowacts">
            <button type="button" class="dk-btn" onClick={openChangePassword}>
              Change password
            </button>
          </div>
        </div>
        <div
          class="se-row"
          data-se-row
          tabIndex={0}
          onKeyDown={(e) => rowKeys(e, { open: data.totp_enabled ? openNewCodes : openSetup })}
          onContextMenu={(e) =>
            menu.open(
              e,
              data.totp_enabled
                ? [
                    { label: "New recovery codes", run: openNewCodes },
                    { label: "Turn off two-factor", run: openDisable, danger: true },
                  ]
                : [{ label: "Set up two-factor", run: openSetup }],
              "Two-factor",
            )
          }
        >
          <div class="se-rowmain">
            <strong>Two-factor</strong>
            <span class={warn ? "se-detail se-warn" : "se-detail"}>{stateText}</span>
          </div>
          <div class="se-rowacts">
            {data.totp_enabled ? (
              <>
                <button type="button" class="dk-btn" onClick={openNewCodes}>
                  New recovery codes
                </button>
                <button type="button" class="dk-btn" onClick={openDisable}>
                  Turn off
                </button>
              </>
            ) : (
              <button type="button" class="dk-btn primary" onClick={openSetup}>
                Set up
              </button>
            )}
          </div>
        </div>
      </div>
      <details class="se-details">
        <summary>Locked out?</summary>
        <div class="se-locked">
          <p class="se-note">On the server, run:</p>
          <code class="se-cmd">{LOCKED_OUT_CMD}</code>
          <div class="se-inline">
            <CopyButton text={LOCKED_OUT_CMD} label="Copy command" />
          </div>
        </div>
      </details>
      {menu.node}
    </section>
  );
}

export function PasskeysPane({
  data,
  act,
  adding,
  onAdding,
}: {
  data: SecurityView;
  act: PartRun;
  /** Open the window for adding one straight away; `onAdding` is told that it has been seen to. */
  adding: boolean;
  onAdding: () => void;
}) {
  useTick(30);
  const menu = useMenu();
  const count = data.passkeys.length;
  const elsewhere = !!data.passkeys_at && data.passkeys_at !== location.origin;

  function openAdd() {
    act.clear();
    void ask<void>("Add a passkey", (close, setLocked) => (
      <AddPasskeyDialog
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
      <RemovePasskeyDialog act={act} close={() => close()} id={id} totpEnabled={data.totp_enabled} />
    ));
  }

  const why = data.passkeys_why || noPasskeys();
  useEffect(() => {
    if (!adding) return;
    onAdding();
    if (!elsewhere && !why) openAdd();
  }, [adding]);
  const note = why
    ? why
    : count
      ? `${count} passkey${count === 1 ? "" : "s"}`
      : "None. Sign in with your fingerprint, face or PIN.";

  return (
    <section class="se-pane" aria-labelledby="se-passkeys">
      <div class="se-panehead">
        <h2 id="se-passkeys">Passkeys</h2>
        <span class="se-spacer" />
        {!elsewhere && !why && (
          <button type="button" class="dk-btn primary" onClick={openAdd}>
            Add a passkey
          </button>
        )}
      </div>
      {act.error && <p class="se-errline" role="alert">{act.error}</p>}
      {act.note && <p class="se-okline" role="status">{act.note}</p>}
      <div class="se-rows">
        <div class="se-row" data-se-row tabIndex={0}>
          <div class="se-rowmain">
            <span class={why ? "se-detail" : "se-detail se-maintext"}>{note}</span>
            {elsewhere && (
              <span class="se-detail">
                Add one at {data.passkeys_at} (change the server address in the app to use it).
              </span>
            )}
          </div>
        </div>
      </div>
      {count > 0 && (
        <div class="se-rows" data-se-rows role="list" aria-label="Passkeys">
          {data.passkeys.map((passkey) => (
            <div
              key={passkey.id}
              class="se-row"
              data-se-row
              role="listitem"
              tabIndex={0}
              onKeyDown={(e) => rowKeys(e, { remove: () => openRemove(passkey.id) })}
              onContextMenu={(e) =>
                menu.open(e, [{ label: "Remove", run: () => openRemove(passkey.id), danger: true }], passkey.name)
              }
            >
              <div class="se-rowmain">
                <strong class="se-name">{passkey.name}</strong>
                <small class="se-detail">
                  Added <span title={stamp(passkey.created)}>{ago(passkey.created)}</span>
                  {" · "}Last used {passkey.last_used ? ago(passkey.last_used) : "never"}
                </small>
              </div>
              <div class="se-rowacts">
                <button
                  type="button"
                  class="dk-btn"
                  aria-label={`Remove ${passkey.name}`}
                  onClick={() => openRemove(passkey.id)}
                >
                  Remove
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
      {count === 1 && !why && (
        <p class="se-note">
          Add a second one on another device, in case you lose this one. Your password always works too.
        </p>
      )}
      {menu.node}
    </section>
  );
}

export function SessionsPane({ sessions, signOut }: { sessions: SessionRow[]; signOut: PartRun }) {
  useTick(30);
  const menu = useMenu();

  function openSignOut() {
    signOut.clear();
    void ask<void>("Sign out everywhere?", (close) => <SignOutDialog act={signOut} close={() => close()} />);
  }

  return (
    <section class="se-pane" aria-labelledby="se-sessions">
      <div class="se-panehead">
        <h2 id="se-sessions">Signed-in browsers</h2>
        <span class="se-spacer" />
        <button type="button" class="dk-btn" disabled={signOut.busy} onClick={openSignOut}>
          Sign out everywhere
        </button>
      </div>
      {signOut.error && <p class="se-errline" role="alert">{signOut.error}</p>}
      {signOut.note && <p class="se-okline" role="status">{signOut.note}</p>}
      {sessions.length ? (
        <div class="se-rows" data-se-rows role="list" aria-label="Signed-in browsers">
          {sessions.map((s) => (
            <div
              key={`${s.created}|${s.ip}|${s.agent}`}
              class="se-row"
              data-se-row
              role="listitem"
              tabIndex={0}
              onKeyDown={(e) => rowKeys(e)}
              onContextMenu={(e) =>
                menu.open(e, [{ label: "Copy address", run: () => void copyText(s.ip) }], s.browser)
              }
            >
              <div class="se-rowmain">
                <strong class="se-name">
                  {s.browser}
                  {s.current && <span class="se-tag good se-inlinetag">This browser</span>}
                </strong>
                <small class="se-detail se-mono">{s.ip}</small>
                <small class="se-detail">
                  Signed in <span title={stamp(s.created)}>{ago(s.created)}</span> · last seen{" "}
                  <span title={stamp(s.seen)}>{ago(s.seen)}</span>
                </small>
              </div>
              <div class="se-rowacts">
                <button type="button" class="dk-btn touch-only" onClick={() => void copyText(s.ip)}>
                  Copy address
                </button>
              </div>
            </div>
          ))}
        </div>
      ) : (
        <p class="se-empty">No sign-ins listed yet</p>
      )}
      <div class="se-inline">
        <button type="button" class="dk-link" onClick={() => openPage("/activity?cat=access")}>
          Past sign-ins
        </button>
      </div>
      {menu.node}
    </section>
  );
}
