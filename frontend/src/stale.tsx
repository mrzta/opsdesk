// Says so when the live link has been down for a while: the numbers on the page are then old.
import { useEffect, useState } from "preact/hooks";
import { reconnectNow, useStream } from "./store";

const AFTER_MS = 30_000;

function ago(ms: number): string {
  const min = Math.round(ms / 60_000);
  return min < 1 ? "less than a minute ago" : min === 1 ? "a minute ago" : min < 60 ? `${min} minutes ago` : "over an hour ago";
}

export function StaleNote() {
  const { state, downSince } = useStream();
  const [now, setNow] = useState(Date.now());
  const down = state !== "live" && downSince > 0;
  useEffect(() => {
    if (!down) return;
    setNow(Date.now());
    const t = setInterval(() => setNow(Date.now()), 10_000);
    return () => clearInterval(t);
  }, [down]);
  if (!down || now - downSince < AFTER_MS) return null;
  return (
    <p class="stale" role="status">
      <span>
        <strong>Live updates stopped {ago(now - downSince)}.</strong> Numbers on this page may be old. OpsDesk keeps trying to reconnect.
      </span>
      <button type="button" class="btn secondary" onClick={reconnectNow}>Try now</button>
    </p>
  );
}
