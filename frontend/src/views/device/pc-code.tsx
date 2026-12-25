// Connect a Windows PC with the app: one code, used once, typed into the app within 15 minutes.
import { useState } from "preact/hooks";
import { read } from "../../api";
import { ask } from "../../modal";
import { op } from "../network/common";
import { usePartAction } from "../settings/common";
import { CopyButton } from "../settings/security-dialogs";

type PcCode = { pc_code: string; expires: number; address: string };

function PcCodeWindow({ name, close }: { name: string; close: () => void }) {
  const act = usePartAction(undefined, false);
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [made, setMade] = useState<PcCode | null>(null);

  async function create(e: Event) {
    e.preventDefault();
    const r = await act.run(() => op<PcCode>("clients.pc_code", { name, password, code }));
    if (r) setMade(r);
  }

  if (made) {
    return (
      <div class="secret">
        <p class="muted">Type these in the app on the PC. The code works once, for 15 minutes.</p>
        <p>Server address</p>
        <p class="mono select">{made.address}</p>
        <p>One-time code</p>
        <p class="mono select">{made.pc_code}</p>
        <p class="sub">
          The PC must be able to open this address: at home, over the VPN it already has, or from anywhere when OpsDesk
          has a public address.
        </p>
        <div class="btn-row">
          <CopyButton text={made.pc_code} label="Copy the code" primary />
          <button type="button" class="btn secondary" onClick={close}>Done</button>
        </div>
      </div>
    );
  }
  return (
    <form class="net-form app-connect-form" onSubmit={create}>
      {act.error && <p class="error" role="alert">{act.error}</p>}
      <p class="muted">
        The app then makes the VPN connection itself, with a key that never leaves the PC. The device's old key stops
        working once the new one does. Whoever controls OpsDesk can manage the PC only after you allow it in the app.
      </p>
      <label class="field">
        <span>Admin password</span>
        <input
          type="password"
          autofocus
          autoComplete="current-password"
          value={password}
          onInput={(e) => setPassword(e.currentTarget.value)}
          required
        />
      </label>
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
      <div class="btn-row">
        <button class="btn" type="submit" disabled={act.busy || !password || !code.trim()}>Make a code</button>
      </div>
    </form>
  );
}

export async function openPcCodeWindow(name: string) {
  const { totp_enabled } = await read<{ totp_enabled: boolean }>("app_tokens.list").catch(() => ({ totp_enabled: true }));
  await ask<void>("Connect with the app", (close) =>
    totp_enabled ? (
      <PcCodeWindow name={name} close={() => close()} />
    ) : (
      <p class="muted">Turn on two-factor sign-in under Settings, Security first.</p>
    ),
  );
}
