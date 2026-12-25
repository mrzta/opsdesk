// Live speeds that can be read: the average of the last 30 seconds, renewed every 10.
import { useEffect, useRef, useState } from "preact/hooks";
import { useRates } from "./store";

const SPAN = 30_000;
const EVERY = 10_000;

export function useSteadyRates(): { up: number; down: number } | null {
  const rates = useRates();
  const seen = useRef<{ t: number; up: number; down: number }[]>([]);
  const [shown, setShown] = useState<{ up: number; down: number } | null>(null);
  if (rates) {
    const last = seen.current[seen.current.length - 1];
    if (!last || last.up !== rates.up || last.down !== rates.down) seen.current.push({ t: Date.now(), up: rates.up, down: rates.down });
  }
  const has = rates !== null && rates !== undefined;
  useEffect(() => {
    if (!has) return;
    const tell = () => {
      const now = Date.now();
      const all = seen.current;
      // each reading holds until the next one, so weigh it by how long it lasted
      while (all.length > 1 && all[1].t <= now - SPAN) all.shift();
      let up = 0, down = 0, time = 0;
      all.forEach((r, i) => {
        const long = Math.max(1, (all[i + 1]?.t ?? now) - Math.max(r.t, now - SPAN));
        up += r.up * long;
        down += r.down * long;
        time += long;
      });
      if (time) setShown({ up: up / time, down: down / time });
    };
    tell();
    const first = setTimeout(tell, 4000); // the first reading is often 0
    const timer = setInterval(tell, EVERY);
    return () => (clearTimeout(first), clearInterval(timer));
  }, [has]);
  return shown;
}
