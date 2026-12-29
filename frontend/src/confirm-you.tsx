import { useState } from "preact/hooks";
import { ApiFailure, call } from "./api";
import { ask } from "./modal";
import { getPasskey, passkeyError } from "./passkey";
import { failText } from "./crash";

let confirmation: Promise<void> | null = null;

async function ensureConfirmed(): Promise<void> {
  if (confirmation) return confirmation;
  confirmation = (async () => {
    const began = await call<{ publicKey: Record<string, unknown> | null; needs_code: boolean }>("security.confirm_begin", {});
    const accepted = await ask<boolean>("Confirm it is you", (close, setLocked) => {
      return <ConfirmYouWindow first={began.publicKey} needsCode={began.needs_code} close={close} setLocked={setLocked} />;
    });
    if (!accepted) throw { status: 403, error: { code: "confirm_cancelled", message: "Confirmation cancelled." } };
  })();
  try {
    await confirmation;
  } finally {
    confirmation = null;
  }
}

function ConfirmYouWindow({
  first,
  needsCode,
  close,
  setLocked,
}: {
  first: Record<string, unknown> | null;
  needsCode: boolean;
  close: (ok: boolean) => void;
  setLocked: (on: boolean) => void;
}) {
  const [publicKey, setPublicKey] = useState(first);
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function passkey() {
    if (!publicKey) return;
    setBusy(true);
    setLocked(true);
    setError("");
    try {
      const credential = await getPasskey(publicKey);
      await call("security.confirm", { credential });
      close(true);
    } catch (e) {
      setError(e instanceof ApiFailure ? e.message : passkeyError(e));
      // The server accepts each challenge once, so the next try needs a new one.
      if (e instanceof ApiFailure) await call<{ publicKey: typeof first }>("security.confirm_begin").then((r) => setPublicKey(r.publicKey), (e2) => setError(`${failText(e)} ${failText(e2)}`));
      setLocked(false);
    } finally {
      setBusy(false);
    }
  }

  async function withPassword(e: Event) {
    e.preventDefault();
    setBusy(true);
    setLocked(true);
    setError("");
    try {
      await call("security.confirm", { password, code });
      close(true);
    } catch (e) {
      setError(e instanceof ApiFailure ? e.message : "Could not confirm it is you.");
      setLocked(false);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form class="form" onSubmit={withPassword}>
      {error && <p class="error" role="alert">{error}</p>}
      {publicKey && (
        <div class="btn-row">
          <button type="button" class="btn" disabled={busy} onClick={() => void passkey()}>
            {busy ? "Waiting…" : "Use your passkey"}
          </button>
        </div>
      )}
      <label class="field">
        <span>Password</span>
        <input
          type="password"
          autoComplete="current-password"
          value={password}
          onInput={(e) => setPassword(e.currentTarget.value)}
        />
      </label>
      {needsCode && (
        <label class="field">
          <span>Two-factor code</span>
          <input autoComplete="one-time-code" value={code} onInput={(e) => setCode(e.currentTarget.value)} />
        </label>
      )}
      <div class="btn-row">
        <button type="submit" class="btn secondary" disabled={busy || !password || (needsCode && !code)}>
          Confirm
        </button>
      </div>
    </form>
  );
}

export async function confirmed<T>(run: () => Promise<T>): Promise<T> {
  let original: unknown;
  try {
    return await run();
  } catch (e) {
    original = e;
    const code = (e as { error?: { code?: string } })?.error?.code;
    if (code !== "confirm_needed") throw e;
  }
  try {
    await ensureConfirmed();
  } catch {
    throw original;
  }
  return run();
}
