// Windows for signing in: passkeys and signing out everywhere.
import { useState } from "preact/hooks";
import { call, signedOut } from "../../../src/api";
import type { PartRun } from "./ui";
import { usePartRun } from "./ui";
import { createPasskey, passkeyError, prefillPasskeyName } from "../../../src/passkey";
import { useHost } from "../../bridge";

type Close = () => void;
type Lock = (on: boolean) => void;

export function useWindowAction(page: PartRun): PartRun {
  const own = usePartRun(undefined, false);
  return {
    ...own,
    run: async <T,>(fn: () => Promise<T>, done?: (r: T) => string) => {
      const ok = await own.run(async () => ({ value: await fn() }));
      return ok && page.run(() => Promise.resolve(ok.value), done);
    },
  };
}

export function SignOutDialog({ act: page, close }: { act: PartRun; close: Close }) {
  const act = useWindowAction(page);
  async function endAll() {
    const r = await act.run(
      () => call("security.end_all_sessions"),
      () => "Signed out everywhere.",
    );
    if (r !== undefined) signedOut();
  }

  return (
    <>
      <p class="dk-muted">Every browser, including this one, has to sign in again.</p>
      {act.error && <p class="dk-err" role="alert">{act.error}</p>}
      <div class="dk-actions">
        <button type="button" class="dk-btn danger" disabled={act.busy} onClick={() => void endAll()}>
          {act.busy ? "Working…" : "Sign out everywhere"}
        </button>
        <button type="button" class="dk-btn" disabled={act.busy} onClick={() => close()}>
          Cancel
        </button>
      </div>
    </>
  );
}

export function AddPasskeyDialog({
  act: page,
  close,
  setLocked,
  totpEnabled,
}: {
  act: PartRun;
  close: Close;
  setLocked: Lock;
  totpEnabled: boolean;
}) {
  const act = useWindowAction(page);
  const phone = useHost().kind === "phone";
  const [name, setName] = useState(prefillPasskeyName());
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");

  async function submit(e: Event) {
    e.preventDefault();
    setLocked(true);
    const result = await act.run(async () => {
      const began = await call<{ publicKey: Record<string, unknown> }>("security.passkey_begin", {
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
      return call<{ id: string }>("security.passkey_add", { name: name.trim(), credential });
    }, () => "Passkey added.");
    setLocked(false);
    if (result) close();
  }

  return (
    <form class="dk-form" onSubmit={(e) => void submit(e)}>
      {phone && (
        <p class="dk-muted">
          The passkey belongs to this phone and is not copied to your Google account.
          {totpEnabled && " A two-factor code works once: if you have just signed in with it, wait for the next one."}
        </p>
      )}
      {act.error && <p class="dk-err" role="alert">{act.error}</p>}
      <label class="dk-field">
        <span>Name</span>
        <input type="text" value={name} autoFocus onInput={(e) => setName(e.currentTarget.value)} required />
      </label>
      <label class="dk-field">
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
          disabled={act.busy || !name.trim() || !password || (totpEnabled && !code.trim())}
        >
          {act.busy ? "Waiting…" : "Add passkey"}
        </button>
      </div>
    </form>
  );
}

export function RemovePasskeyDialog({
  act: page,
  close,
  id,
  totpEnabled,
}: {
  act: PartRun;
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
      () => call("security.passkey_remove", { id, password, code: code.trim() }),
      () => "Passkey removed.",
    );
    if (result !== undefined) close();
  }

  return (
    <form class="dk-form" onSubmit={(e) => void submit(e)}>
      <p class="dk-muted">Removing this passkey signs out every other browser.</p>
      {act.error && <p class="dk-err" role="alert">{act.error}</p>}
      <label class="dk-field">
        <span>Password</span>
        <input
          type="password"
          autoComplete="current-password"
          value={password}
          autoFocus
          onInput={(e) => setPassword(e.currentTarget.value)}
          required
        />
      </label>
      {totpEnabled && (
        <label class="dk-field">
          <span>Two-factor code</span>
          <input autoComplete="one-time-code" value={code} onInput={(e) => setCode(e.currentTarget.value)} required />
        </label>
      )}
      <div class="dk-actions">
        <button type="submit" class="dk-btn danger" disabled={act.busy || !password}>
          {act.busy ? "Working…" : "Remove"}
        </button>
        <button type="button" class="dk-btn" disabled={act.busy} onClick={() => close()}>
          Cancel
        </button>
      </div>
    </form>
  );
}
