// Live speeds that can be read: the average of the last 30 seconds, renewed every 10.
import { useEffect, useState } from "preact/hooks";
import { currentRates, onStream, start } from "./store";

const SPAN = 30_000;
const EVERY = 10_000;

export function useSteadyRates(): { up: number; down: number } | null {
  const [shown, setShown] = useState<{ up: number; down: number } | null>(() => {
    const cur = currentRates();
    return cur ? { up: cur.up, down: cur.down } : null;
  });
  useEffect(() => {
    const seen: { t: number; up: number; down: number }[] = [];
    const push = (r: { up: number; down: number } | undefined | null) => {
      if (!r) return;
      const last = seen[seen.length - 1];
      if (!last || last.up !== r.up || last.down !== r.down) {
        seen.push({ t: Date.now(), up: r.up, down: r.down });
      }
    };
    const tell = () => {
      if (!seen.length) return;
      const now = Date.now();
      // each reading holds until the next one, so weigh it by how long it lasted
      while (seen.length > 1 && seen[1].t <= now - SPAN) seen.shift();
      let up = 0, down = 0, time = 0;
      seen.forEach((r, i) => {
        const long = Math.max(1, (seen[i + 1]?.t ?? now) - Math.max(r.t, now - SPAN));
        up += r.up * long;
        down += r.down * long;
        time += long;
      });
      if (time) {
        const next = { up: up / time, down: down / time };
        setShown((prev) => (prev && prev.up === next.up && prev.down === next.down ? prev : next));
      }
    };
    push(currentRates());
    start();
    const offHello = onStream("hello", (d) => {
      const had = seen.length > 0;
      push((d as { tiles?: { up: number; down: number } })?.tiles);
      if (!had && seen.length) tell();
    });
    const offRates = onStream("rates", (d) => {
      const had = seen.length > 0;
      push((d as { tiles?: { up: number; down: number } })?.tiles);
      if (!had && seen.length) tell();
    });
    tell();
    const first = setTimeout(tell, 4000); // the first reading is often 0
    const timer = setInterval(tell, EVERY);
    return () => {
      offHello();
      offRates();
      clearTimeout(first);
      clearInterval(timer);
    };
  }, []);
  return shown;
}
