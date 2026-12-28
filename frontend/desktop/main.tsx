import { render } from "preact";
import { useCallback, useEffect, useState } from "preact/hooks";
import { SIGNED_OUT } from "../src/api";
import { SignIn } from "./screens/signin";
import { Modals } from "../src/modal";
import { ProgressTray } from "../src/progress";
import { Palette, usePaletteKey } from "./palette";
import { Shell } from "./shell";
import { SetupPage } from "./setup-page";
import { screenFor } from "./screens";
import { usePlace } from "./nav";
import { onLinkClick } from "../src/router";
import { setMode } from "../src/mode";
import { startNotify } from "./notify";
import { startBusy } from "./busy";
import { startTransfers } from "../src/transfers";
import { clearHostSection, hearFromHost, sendToHost } from "./bridge";
import { reconnectNow } from "../src/store";
import { Boundary } from "../src/boundary";
import { startCrashReports } from "../src/crash";
import { currentScheme, loadServerScheme, onSchemeChange } from "../src/scheme";
import "./theme.css";
import "./desktop.css";
import "./palette.css";
import "./depth.css";
import "./colours.css";
import "./hover.css";

function saySession(on: boolean) {
  sendToHost({ action: "session", on });
}

function sayScheme(id: string) {
  sendToHost({ action: "scheme", id });
}

function App() {
  const [palette, setPalette] = useState(false);
  const place = usePlace();
  usePaletteKey(useCallback(() => setPalette((open) => !open), []));
  useEffect(() => {
    if (palette) clearHostSection();
  }, [palette]);
  // null until the server has said whether there is a session.
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  // A new server has no VPN yet: its setup comes before the screens.
  const [noVpn, setNoVpn] = useState(false);
  useEffect(() => {
    sayScheme(currentScheme());
    return onSchemeChange((id) => sayScheme(id));
  }, []);
  useEffect(() => {
    let again: ReturnType<typeof setTimeout> | undefined;
    let activeStop: AbortController | null = null;
    let activeTimer: ReturnType<typeof setTimeout> | undefined;
    let done = false;
    const out = () => {
      done = true;
      clearTimeout(again);
      clearTimeout(activeTimer);
      activeStop?.abort();
      setSignedIn(false);
      saySession(false);
    };
    addEventListener(SIGNED_OUT, out);
    // The screens are inside the app, so a slow server does not keep them away; without a session the sign-in page follows.
    const soon = setTimeout(() => setSignedIn((was) => was ?? true), 2_500);
    // The program is told only what the server has really said: until then this asks again.
    const askLater = () => {
      setSignedIn((was) => was ?? true); // no answer: the screens say so themselves
      if (!done) again = setTimeout(ask, 5_000);
    };
    const ask = () => {
      // A request that never ends must not stop the asking.
      const stop = new AbortController();
      activeStop = stop;
      const timer = setTimeout(() => stop.abort(), 45_000);
      activeTimer = timer;
      fetch("/api/v1/session", { credentials: "same-origin", signal: stop.signal })
        .then(async (r) => {
          if (done) return;
          if (r.status === 401) return out();
          if (!r.ok) return askLater();
          const body = await r.json().catch(() => null);
          const payload = body?.result ?? body;
          setNoVpn(payload?.vpn_ready === false);
          setSignedIn((was) => was ?? true);
          saySession(true);
        }, askLater)
        .finally(() => (clearTimeout(timer), clearTimeout(soon)));
    };
    ask();
    return () => {
      done = true;
      removeEventListener(SIGNED_OUT, out);
      clearTimeout(again);
      clearTimeout(soon);
      clearTimeout(activeTimer);
      activeStop?.abort();
    };
  }, []);
  // "Try again" on the VPN page while this page is open: reconnect, and keep what is on it.
  useEffect(() => hearFromHost((m) => {
    if ((m as { reconnect?: unknown }).reconnect === true) reconnectNow();
  }), []);
  useEffect(() => {
    if (!signedIn) return;
    void loadServerScheme();
    startTransfers();
    startNotify();
    startBusy();
  }, [signedIn]);
  if (signedIn === null) return null;
  // Loading afresh keeps the address, and every list and stream starts again with the new session.
  if (!signedIn) return <Boundary name="sign-in"><SignIn onDone={() => location.reload()} /></Boundary>;
  if (noVpn) return <Boundary name="setup"><SetupPage /></Boundary>;
  return (
    <>
      <Shell onSearch={() => setPalette(true)} />
      <Boundary name="palette" reset={palette}><Palette open={palette} onClose={() => setPalette(false)} /></Boundary>
      <Boundary name="progress"><ProgressTray /></Boundary>
      <div class={place.page && !screenFor(place.page) ? "web dk-windows" : "dk-windows"} onClick={onLinkClick}><Modals /></div>
    </>
  );
}

startCrashReports();
setMode("admin"); // the app has one mode: everything
// The last resort: if even the frame fails, a message with Reload rather than a blank window.
render(<Boundary name="app"><App /></Boundary>, document.getElementById("app")!);
