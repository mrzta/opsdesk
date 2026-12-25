// "Install OpsDesk": Android and desktop Chrome hand the page an install prompt to show; iPhone and iPad
// have none, so they get the two taps to do by hand. So does an Android browser that sends no prompt (it
// was turned down before, the app is already there, or the certificate is not trusted). Closing the bar
// is remembered on this device; the footer brings it back.
import { Download, EllipsisVertical, Share, X } from "lucide-preact";
import { useEffect, useState } from "preact/hooks";

type InstallEvent = Event & { prompt: () => Promise<unknown>; userChoice: Promise<{ outcome: string }> };
const KEY = "opsdesk-install-closed";
let waiting: InstallEvent | null = null; // the browser sends it once, often before the page is drawn
const changed = new EventTarget();
const set = (e: InstallEvent | null) => {
  waiting = e;
  changed.dispatchEvent(new Event("change"));
};
addEventListener("beforeinstallprompt", (e) => {
  e.preventDefault();
  set(e as InstallEvent);
});
addEventListener("appinstalled", () => set(null));

export const isInstalled = () => matchMedia("(display-mode: standalone)").matches || (navigator as { standalone?: boolean }).standalone === true;
export const isApple = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
const isAndroid = /Android/.test(navigator.userAgent);
let asked = false; // the footer link was used: show the steps even if the bar was closed
const wasClosed = () => {
  try {
    return localStorage.getItem(KEY) === "1";
  } catch {
    return false;
  }
};

function useInstall() {
  const [, redraw] = useState(0);
  useEffect(() => {
    const on = () => redraw((n) => n + 1);
    changed.addEventListener("change", on);
    return () => changed.removeEventListener("change", on);
  }, []);
  const run = async () => {
    const e = waiting;
    if (!e) return;
    await e.prompt();
    await e.userChoice;
    set(null); // it works once; the browser sends another when it may be asked again
  };
  return { can: !isInstalled() && !!waiting, run };
}

/** The bar on phones and tablets. */
export function InstallBar() {
  const { can, run } = useInstall();
  const [closed, setClosed] = useState(wasClosed);
  const [late, setLate] = useState(false); // Android sends its prompt shortly after the page, or not at all
  useEffect(() => {
    const t = setTimeout(() => setLate(true), 3000);
    return () => clearTimeout(t);
  }, []);
  const byHand = !isInstalled() && !can && (isApple || (isAndroid && (late || asked)));
  if ((closed && !asked) || !(byHand || (can && matchMedia("(pointer: coarse)").matches))) return null;
  const close = () => {
    asked = false;
    setClosed(true);
    try {
      localStorage.setItem(KEY, "1");
    } catch {
      // private browsing: it comes back next time
    }
  };
  return (
    <section class="install" aria-label="Install OpsDesk">
      <img src="/static/icon-192.png" alt="" width={36} height={36} />
      <p>
        <strong>Install OpsDesk</strong>
        {byHand && isAndroid ? <span>Tap the browser menu <EllipsisVertical size={14} aria-hidden="true" />, then Install app or Add to Home screen.</span> : byHand ? <span>Tap Share <Share size={14} aria-hidden="true" />, then Add to Home Screen.</span> : <span>Opens from your home screen, full screen.</span>}
      </p>
      {!byHand && <button type="button" class="bt" onClick={() => void run()}>Install</button>}
      <button type="button" class="tb-btn" aria-label="Not now" onClick={close}><X size={18} aria-hidden="true" /></button>
    </section>
  );
}

/** In the footer, wherever the browser can install it; also after the bar was closed. */
export function InstallLink() {
  const { can, run } = useInstall();
  if (isInstalled()) return <>{"Running as an app · "}</>;
  if (!can && !isApple && !isAndroid) return null;
  const go = () => {
    if (can) return void run();
    asked = true;
    changed.dispatchEvent(new Event("change"));
    scrollTo(0, 0);
  };
  return <><button type="button" class="btn-link" onClick={go}><Download size={14} aria-hidden="true" /> Install app</button>{" · "}</>;
}
