// Windows for passwords, two-factor setup and recovery codes.
import { useEffect, useRef, useState } from "preact/hooks";
import { call, holdSignOut, read, signedOut } from "../../../src/api";
import type { PartRun } from "./ui";
import { CopyButton, usePartRun } from "./ui";
import { useWindowAction } from "./signin-dialogs";

type Setup = { key: string; qr: string };
type Close = () => void;
type Lock = (on: boolean) => void;

function RecoveryCodes({ codes, close }: { codes: string[]; close: Close }) {
  return (
    <>
      <strong>Your recovery codes</strong>
      <p class="dk-muted">
        Keep these somewhere safe, such as a password manager. <strong>They are shown only once</strong> and OpsDesk
        keeps only a scrambled copy. Each one works a single time if you lose your authenticator app.
      </p>
      <ul class="se-codes" aria-label="Recovery codes">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
      <div class="dk-actions">
        <CopyButton text={codes.join("\n")} label="Copy codes" />
        <button type="button" class="dk-btn primary" onClick={() => close()}>
          I have saved them
        </button>
      </div>
    </>
  );
}

export function NewRecoveryCodesDialog({ act: page, close, setLocked }: { act: PartRun; close: Close; setLocked: Lock }) {
  const act = useWindowAction(page);
  const [code, setCode] = useState("");
  const [pw, setPw] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);

  async function submit(e: Event) {
    e.preventDefault();
    setLocked(true);
    const r = await act.run(
      () => call<{ codes: string[] }>("security.new_recovery_codes", { password: pw, code: code.trim() }),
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
    <form class="dk-form" onSubmit={(e) => void submit(e)}>
      <p>Make 8 new one-time recovery codes. The old codes stop working right away.</p>
      {act.error && <p class="dk-err" role="alert">{act.error}</p>}
      <label class="dk-field">
        <span>Password</span>
        <input
          type="password"
          autoComplete="current-password"
          value={pw}
          autoFocus
          onInput={(e) => setPw(e.currentTarget.value)}
          required
        />
      </label>
      <label class="dk-field">
        <span>Two-factor code</span>
        <input autoComplete="one-time-code" value={code} onInput={(e) => setCode(e.currentTarget.value)} required />
      </label>
      <div class="dk-actions">
        <button type="submit" class="dk-btn primary" disabled={act.busy || !pw || !code.trim()}>
          {act.busy ? "Working…" : "Make new recovery codes"}
        </button>
      </div>
    </form>
  );
}

export function Disable2faDialog({ act: page, close }: { act: PartRun; close: Close }) {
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
      () => call("security.disable_2fa", { password: pw, code: code.trim() }),
      () => "Two-factor sign-in is off.",
    );
    if (r) {
      setPw("");
      close();
    }
  }

  return (
    <form class="dk-form" onSubmit={(e) => void submit(e)}>
      <p>Signing in will only ask for the password. Recovery codes stop working.{manages && " Connected apps that manage a PC stop working until two-factor is on again."}</p>
      {act.error && <p class="dk-err" role="alert">{act.error}</p>}
      <label class="dk-field">
        <span>Password</span>
        <input
          type="password"
          autoComplete="current-password"
          value={pw}
          autoFocus
          onInput={(e) => setPw(e.currentTarget.value)}
          required
        />
      </label>
      <label class="dk-field">
        <span>Two-factor code</span>
        <input autoComplete="one-time-code" value={code} onInput={(e) => setCode(e.currentTarget.value)} required />
      </label>
      <div class="dk-actions">
        <button type="submit" class="dk-btn danger" disabled={act.busy || !pw || !code.trim()}>
          {act.busy ? "Working…" : "Turn off"}
        </button>
        <button type="button" class="dk-btn" disabled={act.busy} onClick={() => close()}>
          Cancel
        </button>
      </div>
    </form>
  );
}

export function Setup2faDialog({
  act: page,
  close,
  setLocked,
  pending,
}: {
  act: PartRun;
  close: Close;
  setLocked: Lock;
  pending: boolean;
}) {
  const act = useWindowAction(page);
  const [step, setStep] = useState<"password" | "scan" | "codes">("password");
  const [setup, setSetup] = useState<Setup | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [startPw, setStartPw] = useState("");
  const [code, setCode] = useState("");

  async function start2fa(e: Event) {
    e.preventDefault();
    const r = await act.run(
      () => call<Setup>("security.start_2fa", { password: startPw }),
      () => "Scan the code, then enter the 6-digit code from your app.",
    );
    if (r) {
      setSetup(r);
      setStartPw("");
      setStep("scan");
    }
  }

  async function confirm2fa(e: Event) {
    e.preventDefault();
    setLocked(true);
    const r = await act.run(
      () => call<{ codes: string[] }>("security.confirm_2fa", { code }),
      () => "Two-factor sign-in is on.",
    );
    if (r) {
      setCodes(r.codes);
      setCode("");
      setStep("codes");
    } else {
      setLocked(false);
    }
  }

  async function cancel2fa() {
    const r = await act.run(() => call("security.cancel_2fa"), () => "Setup cancelled.");
    if (r !== undefined) close();
  }

  if (step === "codes" && codes) return <RecoveryCodes codes={codes} close={close} />;

  if (step === "scan" && setup) {
    return (
      <>
        <p class="dk-muted">
          Scan this code with an authenticator app (or type the key), then enter the 6-digit code it shows.
        </p>
        {act.error && <p class="dk-err" role="alert">{act.error}</p>}
        {setup.qr && (
          <p>
            <img class="se-qr" src={setup.qr} alt="QR code for your authenticator app" width={200} height={200} />
          </p>
        )}
        <dl class="se-dl">
          <dt>Setup key</dt>
          <dd class="se-mono">{setup.key}</dd>
        </dl>
        <form class="dk-form" onSubmit={(e) => void confirm2fa(e)}>
          <label class="dk-field">
            <span>Code from the app</span>
            <input
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={7}
              value={code}
              autoFocus
              onInput={(e) => setCode(e.currentTarget.value)}
              required
            />
          </label>
          <div class="dk-actions">
            <button type="submit" class="dk-btn primary" disabled={act.busy || !code.trim()}>
              {act.busy ? "Working…" : "Turn on two-factor"}
            </button>
            <button type="button" class="dk-btn" disabled={act.busy} onClick={() => void cancel2fa()}>
              Cancel
            </button>
          </div>
        </form>
      </>
    );
  }

  return (
    <form class="dk-form" onSubmit={(e) => void start2fa(e)}>
      <p>
        Add a second step to signing in: a 6-digit code from an authenticator app on your phone. You get 8 one-time
        recovery codes in case you lose it.
      </p>
      {pending && (
        <p>
          A two-factor setup is in progress. Its key is shown only once: start again for a new key, or cancel it.
        </p>
      )}
      {act.error && <p class="dk-err" role="alert">{act.error}</p>}
      <label class="dk-field">
        <span>Password</span>
        <input
          type="password"
          autoComplete="current-password"
          value={startPw}
          autoFocus
          onInput={(e) => setStartPw(e.currentTarget.value)}
          required
        />
      </label>
      <div class="dk-actions">
        <button type="submit" class="dk-btn primary" disabled={act.busy || !startPw}>
          {act.busy ? "Working…" : pending ? "Start again" : "Set up two-factor"}
        </button>
        {pending && (
          <button type="button" class="dk-btn" disabled={act.busy} onClick={() => void cancel2fa()}>
            Cancel
          </button>
        )}
      </div>
    </form>
  );
}

export function ChangePasswordForm({ totpEnabled }: { totpEnabled: boolean }) {
  const act = usePartRun(undefined, false);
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
        call<{ revoked_apps: number }>("security.change_password", {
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
    setDone(r.revoked_apps ? `Password changed and ${r.revoked_apps} connected app${r.revoked_apps === 1 ? "" : "s"} revoked.` : "Password changed.");
  }

  if (done)
    return (
      <>
        <p role="status">{done}</p>
        <div class="dk-actions"><button type="button" class="dk-btn primary" onClick={leave}>OK, sign in again</button></div>
      </>
    );
  return (
    <>
      <p class="dk-muted">Every browser, including this one, has to sign in again.</p>
      {act.error && <p class="dk-err" role="alert">{act.error}</p>}
      <form class="dk-form" onSubmit={(e) => void submit(e)}>
        <label class="dk-field">
          <span>Current password</span>
          <input
            type="password"
            autoComplete="current-password"
            value={curPw}
            autoFocus
            onInput={(e) => setCurPw(e.currentTarget.value)}
            required
          />
        </label>
        <label class="dk-field">
          <span>New password</span>
          <input
            type="password"
            autoComplete="new-password"
            value={newPw}
            onInput={(e) => setNewPw(e.currentTarget.value)}
            required
          />
        </label>
        <label class="dk-field">
          <span>Repeat new password</span>
          <input
            type="password"
            autoComplete="new-password"
            value={confirmPw}
            onInput={(e) => setConfirmPw(e.currentTarget.value)}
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
        <label class="se-check">
          <input
            type="checkbox"
            checked={revokeApps}
            onChange={(e) => setRevokeApps(e.currentTarget.checked)}
          />
          <span>Revoke all connected apps too</span>
        </label>
        <div class="dk-actions">
          <button
            type="submit"
            class="dk-btn primary"
            disabled={act.busy || !curPw || !newPw || !confirmPw || (totpEnabled && !code.trim())}
          >
            {act.busy ? "Working…" : "Change password"}
          </button>
        </div>
      </form>
    </>
  );
}
