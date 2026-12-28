// Poll one async action while it is needed: one request at a time, paused while the
// document is hidden, resumed at once when it becomes visible again, slower after
// errors, and stopped when the component unmounts or the condition turns false.
import { useEffect, useRef } from "preact/hooks";

export function usePoll(
  run: () => Promise<unknown> | void,
  active: boolean,
  interval = 2500,
  immediate = true,
): void {
  const runRef = useRef(run);
  runRef.current = run;
  useEffect(() => {
    if (!active) return;
    let stopped = false;
    let timer = 0;
    let inFlight = false;
    let waitingVisible = false;
    let resumeHandler: (() => void) | null = null;
    let delay = interval;

    const clearTimer = () => {
      if (timer) {
        clearTimeout(timer);
        timer = 0;
      }
    };

    const clearVisible = () => {
      if (resumeHandler) {
        document.removeEventListener("visibilitychange", resumeHandler);
        resumeHandler = null;
      }
      waitingVisible = false;
    };

    const schedule = (ms: number) => {
      if (stopped) return;
      clearTimer();
      timer = window.setTimeout(() => void tick(), ms);
    };

    const waitForVisible = () => {
      if (stopped || waitingVisible) return;
      waitingVisible = true;
      const resume = () => {
        if (stopped || document.hidden) return;
        clearVisible();
        void tick();
      };
      resumeHandler = resume;
      document.addEventListener("visibilitychange", resume);
    };

    const tick = async () => {
      if (stopped) return;
      if (document.hidden) {
        waitForVisible();
        return;
      }
      if (inFlight) return;
      inFlight = true;
      let failed = false;
      try {
        await runRef.current();
      } catch {
        failed = true;
      } finally {
        inFlight = false;
      }
      if (stopped) return;
      delay = failed ? Math.min(delay * 2, 30000) : interval;
      if (document.hidden) waitForVisible();
      else schedule(delay);
    };

    if (immediate) void tick();
    else schedule(interval);

    return () => {
      stopped = true;
      clearTimer();
      clearVisible();
    };
  }, [active, interval, immediate]);
}