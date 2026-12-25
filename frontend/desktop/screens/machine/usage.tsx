// Data a device used, its monthly limit, and when its access ends.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../../src/api";
import type { DeviceVpn } from "../../../src/device-store";
import { bytes } from "../../../src/format";
import type { Device } from "../../../src/types";
import type { ClientHistory } from "../../../src/views/device/vpn-chart";
import { openPage } from "../../nav";
import { errText } from "../../pieces";
import { Btn, op, Table, type Act } from "./parts";

export function DataUsed({ device, vpn, act }: { device: Device; vpn: DeviceVpn; act: Act }) {
  const [cap, setCap] = useState(vpn.usage.cap_gib);
  const [range, setRange] = useState("24h");
  const [hist, setHist] = useState<ClientHistory | null>(null);
  const [picked, setPicked] = useState<number | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let stop = false;
    setHist(null);
    setPicked(null);
    read<ClientHistory>("activity.client_history", { name: vpn.name, range_key: range }).then(
      (r) => !stop && (setHist(r), setError("")),
      (e) => !stop && setError(errText(e)),
    );
    return () => void (stop = true);
  }, [vpn.name, range]);
  const u = vpn.usage;
  const total = hist?.points.reduce((n, p) => n + p.rx + p.tx, 0) ?? 0;
  function pickBar(clientX: number, el: SVGSVGElement) {
    if (!matchMedia("(max-width: 600px), (hover: none) and (pointer: coarse) and (max-height: 600px)").matches || !hist?.points.length) return;
    const r = el.getBoundingClientRect();
    if (!r.width) return;
    const x = ((clientX - r.left) / r.width) * 100;
    let best = 0;
    for (let i = 1; i < hist.points.length; i++) {
      const p = hist.points[i];
      const b = hist.points[best];
      if (Math.abs(p.x + p.w / 2 - x) < Math.abs(b.x + b.w / 2 - x)) best = i;
    }
    setPicked(best);
  }
  return (
    <>
      <p>
        {u.month_label}: {bytes(u.month_total)} ({bytes(u.month_tx)} down, {bytes(u.month_rx)} up)
        {u.cap_bytes > 0 ? `, ${Math.round((100 * u.month_total) / u.cap_bytes)}% of ${bytes(u.cap_bytes)}` : ""}
      </p>
      <form class="mt-form" onSubmit={(e) => (e.preventDefault(), void act.run(() => op("clients.set_usage_cap", { name: vpn.name, cap_gib: cap }), "Monthly limit saved."))}>
        <label class="mt-field"><span>Monthly limit (GiB, empty for none)</span><input value={cap} inputMode="decimal" placeholder="No limit" onInput={(e) => setCap(e.currentTarget.value)} /></label>
        <p class="dk-muted">You get an alert at 80% and 100%. It never turns the device off.</p>
        <Btn submit disabled={act.busy}>Save limit</Btn>
      </form>
      <div class="mt-buttons">
        <select aria-label="Traffic over" value={range} onChange={(e) => setRange(e.currentTarget.value)}>
          <option value="24h">24 h</option><option value="7d">7 d</option><option value="30d">30 d</option>
        </select>
        {hist && <span>{bytes(total)} in this time</span>}
      </div>
      {error && <p class="dk-err" role="alert">{error}</p>}
      {!hist && !error && <p class="dk-muted" role="status">Loading traffic…</p>}
      {hist && !hist.has_data && <p class="dk-muted">No traffic recorded yet.</p>}
      {hist?.has_data && (
        <>
          <svg class="mt-chart" viewBox="0 0 100 100" preserveAspectRatio="none" role="img" aria-label={`Traffic for ${vpn.name}, peak ${hist.peak_h}`} onClick={(e) => pickBar(e.clientX, e.currentTarget)}>
            {hist.points.map((p, i) => (
              <g key={i}>
                <title>{`${p.label}: ${p.tx_h} down, ${p.rx_h} up`}</title>
                <rect class="mt-down" x={p.x} y={100 - p.tx_pct} width={p.w} height={p.tx_pct} />
                <rect class="mt-up" x={p.x} y={100 - p.tx_pct - p.rx_pct} width={p.w} height={p.rx_pct} />
              </g>
            ))}
          </svg>
          <p class="mt-axis"><span>{hist.points[0]?.label}</span><span>Peak {hist.peak_h}. Blue down, green up.</span><span>{hist.points[hist.points.length - 1]?.label}</span></p>
          {picked != null && hist.points[picked] && (
            <p class="mt-picked" role="status">{`${hist.points[picked].label}: ${hist.points[picked].tx_h} down, ${hist.points[picked].rx_h} up`}</p>
          )}
          <details>
            <summary>Numbers</summary>
            <Table head={["Time", "Down", "Up"]} rows={hist.points.map((p) => [p.label, p.tx_h, p.rx_h])} />
          </details>
        </>
      )}
      <button type="button" class="dk-link" onClick={() => openPage(`/activity?cat=connections&device=${encodeURIComponent(device.id)}`)}>When it was online</button>
    </>
  );
}

function localTime(ts: number): string {
  if (!ts) return "";
  const d = new Date(ts * 1000);
  return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

export function Expiry({ vpn, act }: { vpn: DeviceVpn; act: Act }) {
  const [choice, setChoice] = useState(vpn.expiry.state === "active" ? "at" : "never");
  const [at, setAt] = useState(localTime(vpn.expiry.expires_at));
  return (
    <form class="mt-form" onSubmit={(e) => (e.preventDefault(), void act.run(() => op("clients.set_expiry", { name: vpn.name, expiry: choice, at: choice === "at" ? at : "" }), "Expiry saved."))}>
      <p>{vpn.expiry.label || "Never expires."}</p>
      <label class="mt-field">
        <span>Expires</span>
        <select value={choice} onChange={(e) => setChoice(e.currentTarget.value)}>
          <option value="never">Never</option><option value="1d">In 1 day</option><option value="7d">In 7 days</option><option value="30d">In 30 days</option><option value="at">On a date and time</option>
        </select>
      </label>
      {choice === "at" && <label class="mt-field"><span>Date and time</span><input type="datetime-local" value={at} required onInput={(e) => setAt(e.currentTarget.value)} /></label>}
      <Btn submit kind="primary" disabled={act.busy}>Save expiry</Btn>
    </form>
  );
}
