// Sign-in and first setup inside the Windows app, shown over the whole window until there is a session.
// The address bar is left alone, so signing in comes back to where the person was.
import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { Fingerprint, KeyRound, ShieldCheck, UserPlus } from "lucide-preact";
import { getPasskey, noPasskeys, passkeyError } from "./passkey";
import { ask, OldServer, Stale, passkeyOptions, passkeySignIn, said, setupToken, type Answer } from "./signin-data";
import { failText } from "./crash";

type Step = "loading" | "password" | "code" | "setup";

export function SignIn({ onDone }: { onDone: () => void }) {
  const [step, setStep] = useState<Step>("loading");
  const [page, setPage] = useState<Answer>({ ok: true });
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [recovery, setRecovery] = useState(false);
  const csrf = useRef("");
  const errorBox = useRef<HTMLParagraphElement>(null);

  const fail = useCallback((e: unknown) => {
    if (e instanceof OldServer) location.assign("/login"); // its own pages still work
    else setError(failText(e));
  }, []);

  /** Ask for the password step afresh: what it offers and a new token. */
  const start = useCallback(async () => {
    const a = await ask("/login");
    csrf.current = a.csrf ?? "";
    setPage(a);
    setStep(a.no_admin ? "setup" : "password");
  }, []);

  useEffect(() => void start().catch(fail), []);
  // A failure is at the top of the card: keep it in view when the keyboard leaves little room.
  useEffect(() => {
    if (error && matchMedia("(max-width: 600px)").matches) errorBox.current?.scrollIntoView({ block: "nearest" });
  }, [error]);

  /** Where the server says to go next, as a browser would follow it. */
  async function follow(next: string) {
    if (next === "/login/2fa") {
      const a = await ask(next);
      if (a.next) return start();
      csrf.current = a.csrf ?? "";
      setRecovery(false);
      setStep("code");
    } else if (next === "/login") {
      await start();
    } else onDone();
  }

  async function run(work: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      await work();
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  }

  /** Send once more with a new token when the screen was open longer than its old one lasted. */
  async function fresh(page: string, work: () => Promise<Answer>): Promise<Answer> {
    try {
      return await work();
    } catch (e) {
      if (!(e instanceof Stale)) throw e;
      const a = await ask(page);
      if (a.next) return a; // the password step has expired too: back to it
      csrf.current = a.csrf ?? "";
      return work();
    }
  }

  async function send(path: string, form: Record<string, string>) {
    const a = await fresh(path, () => ask(path, csrf.current, form));
    if (a.csrf) csrf.current = a.csrf;
    if (a.next) return follow(a.next);
    setError(said(a) || (a.valid === false ? "That setup link is not right, or it has been used." : "Could not sign in."));
  }

  const submit = (path: string, extra: Record<string, string> = {}) => (e: Event) => {
    e.preventDefault();
    const form = e.currentTarget as HTMLFormElement;
    const values: Record<string, string> = { ...extra };
    for (const [k, v] of new FormData(form)) values[k] = String(v);
    if (values.token !== undefined) values.token = setupToken(values.token);
    void run(async () => {
      try {
        await send(path, values);
      } finally {
        for (const input of form.querySelectorAll<HTMLInputElement>('input[type="password"], input[name="code"]')) input.value = "";
      }
    });
  };

  const passkey = () =>
    void run(async () => {
      const made = await fresh("/login", () => passkeyOptions(csrf.current));
      if (!made.ok || !made.publicKey) return setError(said(made) || "Passkey sign-in is not available here.");
      let credential;
      try {
        credential = await getPasskey(made.publicKey);
      } catch (e) {
        return setError(passkeyError(e));
      }
      const a = await passkeySignIn(csrf.current, credential);
      if (a.next) return follow(a.next);
      setError(said(a) || "That passkey did not work.");
    });

  const title = step === "code" ? "Two-factor code" : "OpsDesk VPN";
  const Icon = step === "setup" ? UserPlus : step === "code" ? ShieldCheck : KeyRound;
  return (
    <main class="si-screen">
      <section class="si-card" aria-labelledby="si-title">
        <span class="si-mark"><Icon size={26} strokeWidth={1.75} aria-hidden="true" /></span>
        <h1 id="si-title" class={step === "code" ? "" : "si-name"}>{title}</h1>
        {step !== "code" && <p>Your own private VPN</p>}
        <p class="si-server">{location.host}</p>
        {error && <p class="si-error" role="alert" ref={errorBox}>{error}</p>}

        {step === "loading" && (error ? (
          <button type="button" class="btn" onClick={() => void run(start)}>Try again</button>
        ) : (
          <p class="si-note" role="status">Loading…</p>
        ))}

        {step === "password" && (
          <>
            {page.passkeys && (!noPasskeys() ? (
              <>
                <button type="button" class="btn secondary" disabled={busy} onClick={passkey}>
                  <Fingerprint size={18} aria-hidden="true" /> Sign in with a passkey
                </button>
                <p class="si-or"><span>or</span></p>
              </>
            ) : (
              <p class="si-note">{noPasskeys()} Use your password.</p>
            ))}
            <form key="password" onSubmit={submit("/login")}>
              <label>User name<input name="username" autoComplete="username" autocapitalize="off" autoCorrect="off" spellcheck={false} inputMode="text" enterKeyHint="next" required autoFocus /></label>
              <label>Password<input name="password" type="password" autoComplete="current-password" autocapitalize="off" autoCorrect="off" spellcheck={false} enterKeyHint="go" required /></label>
              <button class="btn" disabled={busy}>Sign in</button>
            </form>
            <details class="si-note">
              <summary>Forgot the password?</summary>
              Sign in to your server, as when you installed it, and run <code>docker exec -it opsdesk opsdesk-vpn-passwd</code>
            </details>
            {page.passkeys_at && (
              <p class="si-note">Passkeys do not work at this address, only at {page.passkeys_at}. To use one, change the server address in the app to that.</p>
            )}
          </>
        )}

        {step === "code" && (
          <>
            <p class="si-note">{recovery ? "Enter one of your recovery codes. Each works once." : "Enter the 6-digit code from your authenticator app."}</p>
            <form key={recovery ? "recovery" : "code"} onSubmit={submit("/login/2fa")}>
              <label>
                {recovery ? "Recovery code" : "Code"}
                <input name="code" class="si-code" autoComplete="one-time-code" autocapitalize="off" autoCorrect="off" spellcheck={false} inputMode={recovery ? "text" : "numeric"} enterKeyHint="done" maxLength={32} required autoFocus />
              </label>
              <button class="btn" disabled={busy}>Verify</button>
            </form>
            <button type="button" class="link" onClick={() => (setError(""), setRecovery(!recovery))}>
              {recovery ? "Use the authenticator app" : "Use a recovery code"}
            </button>
            <button type="button" class="link" onClick={() => void run(start)}>Back to the password</button>
          </>
        )}

        {step === "setup" && (
          <>
            <p class="si-note">
              {page.setup_ready ? "You are connected. Create your account to finish." : "This server is new. Paste the whole long link that its black window showed. The number alone is not enough. Is that window gone? Run the line that installed it again, and it shows the link once more."}
            </p>
            <form key="setup" onSubmit={submit("/setup")}>
              {!page.setup_ready && <label>Setup link<input name="token" autoComplete="off" autocapitalize="off" autoCorrect="off" spellcheck={false} inputMode="url" enterKeyHint="next" required autoFocus /></label>}
              <label>User name<input name="username" defaultValue="admin" autoComplete="username" autocapitalize="off" autoCorrect="off" spellcheck={false} inputMode="text" enterKeyHint="next" required pattern="[A-Za-z0-9_.\-]{1,32}" maxLength={32} /></label>
              <label>Password<input name="password" type="password" autoComplete="new-password" autocapitalize="off" autoCorrect="off" spellcheck={false} enterKeyHint="next" required minLength={10} /></label>
              <label>Password again<input name="confirm" type="password" autoComplete="new-password" autocapitalize="off" autoCorrect="off" spellcheck={false} enterKeyHint="done" required minLength={10} /></label>
              <p class="si-note">Anyone on the internet can reach this page. Take a long password that you use nowhere else, at least 10 characters, and write it down.</p>
              <button class="btn" disabled={busy}>Create account</button>
            </form>
          </>
        )}
      </section>
    </main>
  );
}
