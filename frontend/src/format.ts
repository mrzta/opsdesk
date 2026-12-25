import { serverNow } from "./store";

export function ago(ts: number): string {
  if (!ts) return "never";
  const s = Math.max(0, serverNow() - ts);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

export function duration(ts: number): string {
  const s = Math.max(0, serverNow() - ts);
  if (s < 60) return "under a minute";
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
  return `${Math.floor(s / 86400)} d`;
}

/** A length of time in seconds, in words. */
export function dur(secs: number): string {
  const s = Math.max(0, Math.round(secs));
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.round(s / 60)} min`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
  return `${Math.floor(s / 86400)} d ${Math.floor((s % 86400) / 3600)} h`;
}

export function bytes(n: number): string {
  const u = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) {
    n /= 1024;
    i++;
  }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
}

/** The one way speed is written: from bytes a second to kbps under 1 Mbps, one decimal up to 10. */
export function rate(bps: number): string {
  const mbps = (Math.max(0, bps) * 8) / 1e6;
  if (mbps < 0.001) return "0 kbps";
  return mbps < 1 ? `${Math.round(mbps * 1000)} kbps` : `${mbps.toFixed(mbps >= 10 ? 0 : 1)} Mbps`;
}
