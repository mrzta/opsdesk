// Windows for signing in: passwords, two-factor setup, recovery codes and signing out.
import { useEffect, useRef, useState } from "preact/hooks";
import { type Act, useAct } from "./act";
import { call as op, holdSignOut, read, signedOut, signOut } from "./api";
import { Mark } from "./parts";
import { createPasskey, passkeyError, prefillPasskeyName } from "./passkey";

/** A window is drawn apart from its page, so it keeps its own busy state and error; once it has worked,
 * the page reloads and says so. */
function useWindowAction(page: Act): Act {
  const own = useAct();
  return {
    ...own,
    run: async <T,>(fn: () => Promise<T>, done?: (r: T) => string) => {
      const ok = await own.run(async () => ({ value: await fn() }));
      return ok && page.run(() => Promise.resolve(ok.value), done);
    },
  };
}
type Setup = { key: string; qr: string };
type Close = () => void;
type Lock = (on: boolean) => void;

function RecoveryCodes({ codes, close }: { codes: string[]; close: Close }) {
  return (
    <>
      <strong>Your recovery codes</strong>
      <p class="muted">
        Keep them somewhere safe, like a password manager. <strong>They are shown only now.</strong> Each one signs you in once,
        for when you lose the phone with your authenticator app.
      </p>
      <ul class="code-list mono box" aria-label="Recovery codes">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
      <div class="btn-row">
        <button type="button" class="btn" onClick={() => close()}>
          I have saved them
        </button>
      </div>
    </>
  );
}

/** Make new recovery codes: password first, then the codes once in the same window. */
export function NewRecoveryCodesWindow({ act: page, close, setLocked }: { act: Act; close: Close; setLocked: Lock }) {
  const act = useWindowAction(page);
  const [code, setCode] = useState("");
  const [pw, setPw] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);

  async function submit(e: Event) {
    e.preventDefault();
    setLocked(true);
    const r = await act.run(
      () => op<{ codes: string[] }>("security.new_recovery_codes", { password: pw, code: code.trim() }),
      () => "New recovery codes made. The old codes stop working.",
    );
    if (r) {
      setCodes(r.codes);
      setPw("");
    } else {
      setLocked(false);
    }
  }

  if (codes) return <RecoveryCodes codes={codes} close={close} />;
  return (
    <form class="form" onSubmit={submit}>
      <p class="muted">You get 8 new recovery codes. The old codes stop working right away.</p>
      {act.error && <p class="error" role="alert">{act.error}</p>}
      <label class="field">
        <span>Password</span>
        <input
          id="sec-codes-pw"
          type="password"
          autoComplete="current-password"
          value={pw}
          onInput={(e) => setPw(e.currentTarget.value)}
          required
        />
      </label>
      <label class="field">
        <span>Two-factor code</span>
        <input autoComplete="one-time-code" value={code} onInput={(e) => setCode(e.currentTarget.value)} required />
      </label>
      <div class="btn-row">
        <button class="btn" type="submit" disabled={act.busy || !pw || !code.trim()}>
          Make new recovery codes
        </button>
      </div>
    </form>
  );
}

export function WebOffWindow({ act: page, web, close }: { act: Act; web: { needs_code: boolean; command: string }; close: Close }) {
  const act = useWindowAction(page);
  const [code, setCode] = useState("");
  const [pw, setPw] = useState("");
  async function submit(e: Event) {
    e.preventDefault();
    const r = await act.run(() => op("web_interface.set", { on: false, password: pw, code: code.trim() }), () => "The web interface is off.");
    if (!r) return;
    setPw("");
    location.reload(); // this page is gone too
  }
  return (
    <form class="form" onSubmit={submit}>
      <p class="muted">Browsers get no page and no sign-in any more, and this page closes too. Everybody stays connected, and can still sign in to the apps. Invitations and links for new devices still open.</p>
      <p class="muted">To turn it on again, run this on the server:</p>
      <p class="mono box">{web.command}</p>
      {act.error && <p class="error" role="alert">{act.error}</p>}
      <label class="field"><span>Password</span><input type="password" autoComplete="current-password" required value={pw} onInput={(e) => setPw(e.currentTarget.value)} /></label>
      {web.needs_code && <label class="field"><span>Two-factor or recovery code</span><input autoComplete="one-time-code" required value={code} onInput={(e) => setCode(e.currentTarget.value)} /></label>}
      <div class="btn-row">
        <button class="btn" disabled={act.busy}>{act.busy ? "Turning off…" : "Turn off"}</button>
        <button type="button" class="btn secondary" onClick={() => close()}>Cancel</button>
      </div>
    </form>
  );
}

/** Another authenticator app: the old one ends, after the password and a code. */
export function Disable2faWindow({ act: page, close }: { act: Act; close: Close }) {
  const act = useWindowAction(page);
  const [manages, setManages] = useState(false);
  useEffect(() => {
    read<{ tokens: { scope: string }[] }>("app_tokens.list").then((r) => setManages(r.tokens.some((t) => t.scope === "manage")), () => {});
  }, []);
  const [code, setCode] = useState("");
  const [pw, setPw] = useState("");

  async function submit(e: Event) {
    e.preventDefault();
    const r = await act.run(
      () => op("security.disable_2fa", { password: pw, code: code.trim() }),
      () => "",
    );
    if (r) location.reload(); // it is set up again there, before anything else
  }

  return (
    <form class="form" onSubmit={submit}>
      <p class="muted">For a new phone, or another authenticator app. The old codes stop working at once, and the next page sets up the new ones.{manages && " Connected apps that manage a PC stop working until then."}</p>
      {act.error && <p class="error" role="alert">{act.error}</p>}
      <label class="field">
        <span>Password</span>
        <input
          id="sec-off-pw"
          type="password"
          autoComplete="current-password"
          value={pw}
          onInput={(e) => setPw(e.currentTarget.value)}
          required
        />
      </label>
      <label class="field">
        <span>Two-factor code</span>
        <input autoComplete="one-time-code" value={code} onInput={(e) => setCode(e.currentTarget.value)} required />
      </label>
      <div class="btn-row">
        <button class="btn" type="submit" disabled={act.busy || !pw || !code.trim()}>
          Continue
        </button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={() => close()}>
          Cancel
        </button>
      </div>
    </form>
  );
}

/** The admin's account opens everything, so it has a second factor before it opens anything. */
export function TwoFactorFirst() {
  const act = useAct();
  const [setup, setSetup] = useState<Setup | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const begin = async (e: Event) => {
    e.preventDefault();
    const r = await act.run(() => op<Setup>("security.start_2fa", { password }), () => "");
    if (r) setSetup(r);
  };
  const confirm = async (e: Event) => {
    e.preventDefault();
    const r = await act.run(() => op<{ codes: string[] }>("security.confirm_2fa", { code }), () => "");
    if (r) setCodes(r.codes);
  };
  const error = act.error && <p class="error" role="alert">{act.error}</p>;
  return (
    <main class="main setup alone">
      <p class="brand"><Mark />OpsDesk VPN</p>
      <section class="card pad flow">
        <h1>{codes ? "Keep these recovery codes" : "Protect your account"}</h1>
        {codes ? <RecoveryCodes codes={codes} close={() => location.reload()} /> : !setup ? (
          <form class="form" onSubmit={begin}>
            <p>Whoever is signed in here controls your whole VPN. So from now on signing in takes your password and a code from your phone.</p>
            <p>You need an authenticator app on your phone for that. If you have none, install <strong>Google Authenticator</strong>, <strong>Microsoft Authenticator</strong> or <strong>Aegis</strong> now.</p>
            {error}
            <label class="field"><span>Your password, once more</span><input type="password" autoComplete="current-password" required value={password} onInput={(e) => setPassword(e.currentTarget.value)} /></label>
            <div class="btn-row"><button class="btn" disabled={act.busy || !password}>{act.busy ? "One moment…" : "Next"}</button></div>
          </form>
        ) : (
          <form class="form" onSubmit={confirm}>
            <p>Open the authenticator app, tap +, and scan this picture. Then type the 6 digits that it shows.</p>
            {setup.qr && <img class="qr" src={setup.qr} alt="QR code for your authenticator app" />}
            <details><summary>I can't scan it</summary><p>Type this key in the authenticator app:</p><p class="mono box">{setup.key}</p></details>
            {error}
            <label class="field"><span>The 6 digits</span><input autoFocus inputMode="numeric" autoComplete="one-time-code" maxLength={7} required value={code} onInput={(e) => setCode(e.currentTarget.value)} /></label>
            <div class="btn-row"><button class="btn" disabled={act.busy || !code.trim()}>{act.busy ? "One moment…" : "Turn it on"}</button></div>
          </form>
        )}
      </section>
      {!codes && <button type="button" class="link" onClick={() => void signOut()}>Sign out</button>}
    </main>
  );
}

/** Confirm signing out every browser, in a window over the page. */
export function SignOutWindow({ act: page, close }: { act: Act; close: Close }) {
  const act = useWindowAction(page);
  async function endAll() {
    const r = await act.run(
      () => op("security.end_all_sessions"),
      () => "Signed out everywhere.",
    );
    if (r) signedOut();
  }

  return (
    <>
      <p class="muted">Every browser, including this one, has to sign in again.</p>
      {act.error && <p class="error" role="alert">{act.error}</p>}
      <div class="btn-row">
        <button type="button" class="btn" disabled={act.busy} onClick={() => void endAll()}>
          {act.busy ? "Working…" : "Sign out everywhere"}
        </button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={() => close()}>
          Cancel
        </button>
      </div>
    </>
  );
}

export function AddPasskeyWindow({
  act: page,
  close,
  setLocked,
  totpEnabled,
}: {
  act: Act;
  close: Close;
  setLocked: Lock;
  totpEnabled: boolean;
}) {
  const act = useWindowAction(page);
  const [name, setName] = useState(prefillPasskeyName());
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");

  async function submit(e: Event) {
    e.preventDefault();
    setLocked(true);
    const result = await act.run(async () => {
      const began = await op<{ publicKey: Record<string, unknown> }>("security.passkey_begin", {
        password,
        ...(totpEnabled ? { code } : {}),
      });
      let credential;
      try {
        credential = await createPasskey(began.publicKey);
      } catch (error) {
        const cancelled = error instanceof DOMException && error.name === "NotAllowedError";
        throw new Error(cancelled ? "Cancelled. No passkey was added." : passkeyError(error));
      }
      return op<{ id: string }>("security.passkey_add", { name: name.trim(), credential });
    }, () => "Passkey added.");
    setLocked(false);
    if (result) close();
  }

  return (
    <form class="form" onSubmit={submit}>
      {act.error && <p class="error" role="alert">{act.error}</p>}
      <label class="field">
        <span>Name</span>
        <input
          type="text"
          value={name}
          onInput={(e) => setName(e.currentTarget.value)}
          required
        />
      </label>
      <label class="field">
        <span>Password</span>
        <input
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
            autoComplete="one-time-code"
            maxLength={19}
            value={code}
            onInput={(e) => setCode(e.currentTarget.value)}
            required
          />
        </label>
      )}
      <div class="btn-row">
        <button type="submit" class="btn" disabled={act.busy || !name.trim() || !password || (totpEnabled && !code.trim())}>
          {act.busy ? "Waiting…" : "Add passkey"}
        </button>
      </div>
    </form>
  );
}

export function RemovePasskeyWindow({
  act: page,
  close,
  id,
  totpEnabled,
}: {
  act: Act;
  close: Close;
  id: string;
  totpEnabled: boolean;
}) {
  const act = useWindowAction(page);
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");

  async function submit(e: Event) {
    e.preventDefault();
    const result = await act.run(
      () => op("security.passkey_remove", { id, password, code: code.trim() }),
      () => "Passkey removed.",
    );
    if (result !== undefined) close();
  }

  return (
    <form class="form" onSubmit={submit}>
      <p class="muted">Removing this passkey signs out every other browser.</p>
      {act.error && <p class="error" role="alert">{act.error}</p>}
      <label class="field">
        <span>Password</span>
        <input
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
          <input autoComplete="one-time-code" value={code} onInput={(e) => setCode(e.currentTarget.value)} required />
        </label>
      )}
      <div class="btn-row">
        <button type="submit" class="btn" disabled={act.busy || !password}>Remove</button>
        <button type="button" class="btn secondary" disabled={act.busy} onClick={() => close()}>Cancel</button>
      </div>
    </form>
  );
}

/** Change the admin sign-in password, defaulting to revoking all connected apps. */
export function ChangePasswordForm({ totpEnabled }: { totpEnabled: boolean }) {
  const act = useAct();
  const [curPw, setCurPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [confirmPw, setConfirmPw] = useState("");
  const [code, setCode] = useState("");
  const [revokeApps, setRevokeApps] = useState(true);
  const [done, setDone] = useState("");
  const leave = () => (holdSignOut(false), signedOut());
  // Going away any other way releases the hold, and signs out if the password was changed, also when the
  // answer comes after the window has gone.
  const gone = useRef(false);
  const changed = useRef(false);
  useEffect(
    () => () => {
      gone.current = true;
      holdSignOut(false);
      if (changed.current) signedOut();
    },
    [],
  );

  async function submit(e: Event) {
    e.preventDefault();
    holdSignOut(true);
    const r = await act.run(
      () =>
        op<{ revoked_apps: number }>("security.change_password", {
          current_password: curPw,
          new_password: newPw,
          confirm_password: confirmPw,
          code,
          revoke_apps: revokeApps,
        }),
    );
    if (!r) return holdSignOut(false);
    changed.current = true;
    if (gone.current) return leave();
    setDone(r.revoked_apps ? `Password changed, and ${r.revoked_apps} connected app${r.revoked_apps === 1 ? " is" : "s are"} disconnected.` : "Password changed.");
  }

  if (done)
    return (
      <>
        <p role="status">{done}</p>
        <div class="btn-row"><button type="button" class="btn" onClick={leave}>OK, sign in again</button></div>
      </>
    );
  return (
    <>
      <p class="muted">Every browser, including this one, has to sign in again.</p>
      {act.error && <p class="error" role="alert">{act.error}</p>}
      <form class="form" onSubmit={submit}>
        <label class="field">
          <span>Current password</span>
          <input
            id="chg-pw-cur"
            type="password"
            autoComplete="current-password"
            value={curPw}
            onInput={(e) => setCurPw(e.currentTarget.value)}
            required
          />
        </label>
        <label class="field">
          <span>New password</span>
          <input
            id="chg-pw-new"
            type="password"
            autoComplete="new-password"
            value={newPw}
            onInput={(e) => setNewPw(e.currentTarget.value)}
            required
          />
        </label>
        <label class="field">
          <span>Repeat new password</span>
          <input
            id="chg-pw-confirm"
            type="password"
            autoComplete="new-password"
            value={confirmPw}
            onInput={(e) => setConfirmPw(e.currentTarget.value)}
            required
          />
        </label>
        {totpEnabled && (
          <label class="field">
            <span>Two-factor code</span>
            <input
              id="chg-pw-code"
              autoComplete="one-time-code"
              maxLength={19}
              value={code}
              onInput={(e) => setCode(e.currentTarget.value)}
              required
            />
          </label>
        )}
        <label class="tick">
          <input
            type="checkbox"
            checked={revokeApps}
            onChange={(e) => setRevokeApps(e.currentTarget.checked)}
          />
          <span>Disconnect all connected apps too</span>
        </label>
        <div class="btn-row">
          <button
            class="btn"
            type="submit"
            disabled={act.busy || !curPw || !newPw || !confirmPw || (totpEnabled && !code.trim())}
          >
            {act.busy ? "Changing…" : "Change password"}
          </button>
        </div>
      </form>
    </>
  );
}
