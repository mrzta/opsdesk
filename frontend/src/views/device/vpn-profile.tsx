// VPN connection, profile download and one-time invite sections.
import { ago, bytes, rate } from "../../format";
import type { DeviceVpn } from "../../device-store";
import { Confirm, op } from "../network/common";
import type { VpnRun } from "./vpn-types";
import { copyText } from "../../crash";

export function VpnProfileSections({
  vpn,
  liveRate,
  busy,
  enableExp,
  setEnableExp,
  inviteReveal,
  copied,
  setInviteReveal,
  setCopied,
  ttl,
  setTtl,
  run,
  createInvite,
}: {
  vpn: DeviceVpn;
  liveRate: [number, number] | null;
  busy: boolean;
  enableExp: string;
  setEnableExp: (value: string) => void;
  inviteReveal: { url: string; expires: number } | null;
  copied: boolean;
  setInviteReveal: (value: { url: string; expires: number } | null) => void;
  setCopied: (value: boolean) => void;
  ttl: string;
  setTtl: (value: string) => void;
  run: VpnRun;
  createInvite: (e: Event) => void;
}) {
  const encName = encodeURIComponent(vpn.name);
  const downBps = liveRate ? liveRate[1] : 0;
  const upBps = liveRate ? liveRate[0] : 0;

  // What people come here for goes first; a PC that made its own key has none.
  const qr = (
    <section class="card flow" aria-label="WireGuard profile">
      <h2 class="ph-section">{vpn.profile_available ? "QR code" : "No QR code"}</h2>
      {vpn.profile_available ? (
        <div class="stack">
          <img class="qr" src={`/api/v1/files/clients/${encName}/qr.svg`} alt={`QR code for ${vpn.name}`} width={240} height={240} />
          <div class="stack">
            <p class="sub">Scan in the WireGuard app, or download the file. Both contain this client's private key.</p>
            <a class="btn secondary" href={`/api/v1/files/clients/${encName}/config`} download>Download {vpn.name}.conf</a>
          </div>
        </div>
      ) : (
        <p class="sub">This PC made its own private key, so the server no longer has a QR code or configuration to download. If it loses the key, add a new PC instead of using this profile.</p>
      )}
    </section>
  );
  return (
    <>
      <div class="cards">
        {vpn.profile_available && qr}
        <section class="card flow" aria-label="VPN status">
          <h2 class="ph-section">Connection</h2>
          <dl>
            <dt>Profile</dt><dd class="mono">{vpn.name}</dd>
            <dt>Status</dt><dd>{vpn.enabled ? "Enabled" : vpn.expiry.state === "expired" ? "Expired" : "Turned off"}</dd>
            <dt>IPv4</dt><dd class="mono">{vpn.ip || "—"}</dd>
            {vpn.ip6 && <><dt>IPv6</dt><dd class="mono">{vpn.ip6}</dd></>}
            <dt>Last handshake</dt><dd>{ago(vpn.handshake)}</dd>
            <dt>Live traffic</dt><dd>{liveRate ? `↓ ${rate(downBps)} · ↑ ${rate(upBps)}` : "0 Mbps"}</dd>
            <dt>Since up</dt><dd>↓ {bytes(vpn.tx)} · ↑ {bytes(vpn.rx)}</dd>
            {vpn.endpoint && <><dt>Connects from</dt><dd>{vpn.place_label ? `${vpn.place_label} · ` : ""}<span class="mono">{vpn.endpoint}</span></dd></>}
            <dt>Created</dt><dd>{vpn.created ? ago(vpn.created) : "—"}</dd>
          </dl>
          <div class="btn-row">
            {vpn.enabled ? (
              <Confirm label="Disable VPN access" title={`Disable ${vpn.name}?`} confirmLabel="Disable" secondary busy={busy} onConfirm={async () => { await run(() => op("clients.disable", { name: vpn.name }), "VPN access disabled."); }}>
                This device will not be able to connect and any active invite link is revoked.
              </Confirm>
            ) : vpn.expiry.state === "expired" ? (
              <form class="btn-row" onSubmit={(e) => { e.preventDefault(); void run(() => op("clients.enable", { name: vpn.name, expiry: enableExp }), "VPN access enabled."); }}>
                <select aria-label="New expiry" value={enableExp} onChange={(e) => setEnableExp(e.currentTarget.value)}>
                  <option value="never">Never expires</option><option value="1d">1 day</option><option value="7d">7 days</option><option value="30d">30 days</option>
                </select>
                <button type="submit" class="btn" disabled={busy}>Enable</button>
              </form>
            ) : (
              <button type="button" class="btn" disabled={busy} onClick={() => void run(() => op("clients.enable", { name: vpn.name }), "VPN access enabled.")}>Enable VPN access</button>
            )}
          </div>
        </section>
        {!vpn.profile_available && qr}
      </div>

      <section class="card flow" aria-label="One-time invite link">
        <h2 class="ph-section">One-time invite link</h2>
        {inviteReveal && (
          <div class="flow" aria-live="polite">
            <p><strong>Shown once — copy it now.</strong> Opening it once uses it up. The device must be able to open this address.</p>
            <code class="cmd">{inviteReveal.url}</code>
            <div class="btn-row">
              <button type="button" class="btn secondary" onClick={() => copyText(inviteReveal.url).then((ok) => ok && (setCopied(true), setTimeout(() => setCopied(false), 1500)))}>
                {copied ? "Copied" : "Copy link"}
              </button>
              <span class="sub">Expires {new Date(inviteReveal.expires * 1000).toLocaleString()}</span>
            </div>
          </div>
        )}
        {vpn.invite ? (
          <dl>
            <dt>Status</dt><dd>{vpn.invite.state === "active" ? "Ready to use" : vpn.invite.state}</dd>
            <dt>Created</dt><dd>{ago(vpn.invite.created)}</dd>
            <dt>Expires</dt><dd>{new Date(vpn.invite.expires * 1000).toLocaleString()}</dd>
            {vpn.invite.used_at > 0 && <><dt>Used</dt><dd>{ago(vpn.invite.used_at)}{vpn.invite.used_ip ? ` from ${vpn.invite.used_ip}` : ""}</dd></>}
          </dl>
        ) : (
          <p class="sub">No invite link yet. Send a one-time link instead of copying the file.</p>
        )}
        <form class="btn-row" onSubmit={createInvite}>
          <select aria-label="Link lasts" value={ttl} onChange={(e) => setTtl(e.currentTarget.value)}>
            <option value="1h">1 hour</option><option value="24h">24 hours</option><option value="7d">7 days</option>
          </select>
          <button type="submit" class="btn secondary" disabled={busy}>Create link</button>
          {vpn.invite?.active && (
            <button type="button" class="btn secondary" disabled={busy} onClick={() => { setInviteReveal(null); void run(() => op("invites.revoke", { name: vpn.name }), "Invite link revoked."); }}>Revoke link</button>
          )}
        </form>
      </section>
    </>
  );
}
