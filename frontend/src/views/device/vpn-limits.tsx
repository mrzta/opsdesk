// VPN expiry, usage cap, traffic history and profile removal sections.
import { bytes } from "../../format";
import type { DeviceVpn } from "../../device-store";
import type { Device } from "../../types";
import { op } from "../network/common";
import { HIST_RANGES, TrafficChart, type ClientHistory } from "./vpn-chart";
import type { VpnRun } from "./vpn-types";

export function VpnLimitsSections({
  device,
  vpn,
  busy,
  expiryChoice,
  setExpiryChoice,
  expiryAt,
  setExpiryAt,
  capGib,
  setCapGib,
  run,
  histRange,
  setHistRange,
  histErr,
  hist,
  removeOpen,
  setRemoveOpen,
  removeText,
  setRemoveText,
  removeClient,
}: {
  device: Device;
  vpn: DeviceVpn;
  busy: boolean;
  expiryChoice: "never" | "1d" | "7d" | "30d" | "at";
  setExpiryChoice: (value: "never" | "1d" | "7d" | "30d" | "at") => void;
  expiryAt: string;
  setExpiryAt: (value: string) => void;
  capGib: string;
  setCapGib: (value: string) => void;
  run: VpnRun;
  histRange: string;
  setHistRange: (value: string) => void;
  histErr: string;
  hist: ClientHistory | null;
  removeOpen: boolean;
  setRemoveOpen: (value: boolean) => void;
  removeText: string;
  setRemoveText: (value: string) => void;
  removeClient: (e: Event) => void;
}) {
  const capPct = vpn.usage.cap_bytes > 0 ? Math.round((100 * vpn.usage.month_total) / vpn.usage.cap_bytes) : 0;

  return (
    <>
      <div class="cards">
        <section class="card flow" aria-label="Expiry">
          <h2 class="ph-section">Expiry</h2>
          <p class="sub">{vpn.expiry.label || "Never expires."}</p>
          <form class="net-form" onSubmit={(e) => { e.preventDefault(); void run(() => op("clients.set_expiry", { name: vpn.name, expiry: expiryChoice, at: expiryChoice === "at" ? expiryAt : "" }), "Expiry saved."); }}>
            <label class="field">
              <span>Expires</span>
              <select value={expiryChoice} onChange={(e) => setExpiryChoice(e.currentTarget.value as typeof expiryChoice)}>
                <option value="never">Never</option><option value="1d">In 1 day</option><option value="7d">In 7 days</option><option value="30d">In 30 days</option><option value="at">On a date and time</option>
              </select>
            </label>
            {expiryChoice === "at" && <label class="field"><span>Date and time</span><input type="datetime-local" value={expiryAt} onInput={(e) => setExpiryAt(e.currentTarget.value)} required /></label>}
            <div><button type="submit" class="btn secondary" disabled={busy}>Save expiry</button></div>
          </form>
        </section>

        <section class="card flow" aria-label="Monthly usage cap">
          <h2 class="ph-section">Data usage &amp; cap</h2>
          <p class="sub">
            {vpn.usage.month_label}: {bytes(vpn.usage.month_total)} (↓ {bytes(vpn.usage.month_tx)} · ↑ {bytes(vpn.usage.month_rx)})
            {vpn.usage.cap_bytes > 0 ? ` · ${capPct}% of ${bytes(vpn.usage.cap_bytes)}` : ""}
          </p>
          <form class="net-form" onSubmit={(e) => { e.preventDefault(); void run(() => op("clients.set_usage_cap", { name: vpn.name, cap_gib: capGib }), "Monthly cap saved."); }}>
            <label class="field"><span>Monthly cap (GiB, blank for none)</span><input value={capGib} inputMode="decimal" placeholder="No cap" onInput={(e) => setCapGib(e.currentTarget.value)} /></label>
            <p class="sub">Alerts at 80% and 100% of this month's total; never turns the client off.</p>
            <div><button type="submit" class="btn secondary" disabled={busy}>Save cap</button></div>
          </form>
        </section>
      </div>

      <section aria-label="Traffic history" class="stack">
        <div class="section-head">
          <h2 class="ph-section">Traffic history</h2>
          <div class="seg" role="group" aria-label="Traffic range">
            {HIST_RANGES.map(([k, label]) => <button key={k} type="button" aria-pressed={histRange === k} onClick={() => setHistRange(k)}>{label}</button>)}
          </div>
        </div>
        {histErr && <p class="error" role="alert">{histErr}</p>}
        {!hist && !histErr && <p class="muted">Loading traffic history…</p>}
        {hist && !hist.has_data && <p class="muted">No traffic history recorded yet.</p>}
        {hist && hist.has_data && (
          <>
            <TrafficChart hist={hist} name={vpn.name} />
            <p><a href={`/app/activity?cat=connections&device=${encodeURIComponent(device.id)}`}>When it was online →</a></p>
          </>
        )}
      </section>

      <section class="card flow" aria-label="Remove VPN profile">
        <h2 class="ph-section">Remove VPN profile</h2>
        <p class="sub">Deletes this client's keys and profile. The device loses VPN access at once and will need a new profile to reconnect.{vpn.managed ? " A managed server on this address stops being managed." : ""}</p>
        {!removeOpen ? (
          <div><button type="button" class="btn danger" onClick={() => setRemoveOpen(true)}>Remove {vpn.name}</button></div>
        ) : (
          <form class="confirm" onSubmit={removeClient}>
            <strong>Remove {vpn.name}?</strong>
            <p class="muted">Type <span class="mono">{vpn.name}</span> to confirm permanent removal.</p>
            <label class="field"><span>Client name</span><input value={removeText} autoComplete="off" placeholder={vpn.name} onInput={(e) => setRemoveText(e.currentTarget.value)} required /></label>
            <div class="btn-row">
              <button type="submit" class="btn danger" disabled={busy || removeText.trim() !== vpn.name}>{busy ? "Removing…" : "Remove permanently"}</button>
              <button type="button" class="btn secondary" onClick={() => (setRemoveOpen(false), setRemoveText(""))}>Cancel</button>
            </div>
          </form>
        )}
      </section>
    </>
  );
}
