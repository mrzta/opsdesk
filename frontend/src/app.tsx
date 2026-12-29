// Starts the page, for the website and inside the Windows and Android apps (desktop/).
import { type ComponentChildren, render } from "preact";
import { useEffect, useState } from "preact/hooks";
import { IN_APP, session, SIGNED_OUT, type Session } from "./api";
import { Boundary } from "./boundary";
import { hasHost, openVpnSection, sendToHost } from "./bridge";
import { failText, startCrashReports } from "./crash";
import { Modals } from "./modal";
import { Page } from "./page";
import { SetupView } from "./setup";
import { SignIn } from "./signin";
import { giveThisPC } from "./this-pc";
import "./style.css";

const OFFLINE_AFTER_MS = 30_000;

function App() {
  const [me, setMe] = useState<Session | null>(null);
  const [out, setOut] = useState(false);
  const [error, setError] = useState("");
  const [slow, setSlow] = useState(false);
  const load = () =>
    session().then(
      (s) => (setMe(s), setError(""), sendToHost({ action: "session", on: true })),
      (e) => setError(failText(e)),
    );
  useEffect(() => {
    document.title = "OpsDesk VPN";
    const signedOut = () => (setOut(true), sendToHost({ action: "session", on: false }));
    addEventListener(SIGNED_OUT, signedOut);
    const stop = giveThisPC(); // before the app hears of the sign-in
    void load();
    return () => (stop(), removeEventListener(SIGNED_OUT, signedOut));
  }, []);
  useEffect(() => {
    if (me || out) return;
    const timer = setInterval(() => void load(), 5000); // the server may only be starting
    return () => clearInterval(timer);
  }, [!!me, out]);
  useEffect(() => {
    const timer = setTimeout(() => setSlow(true), 5000);
    return () => clearTimeout(timer);
  }, []);
  // The app shows its own VPN page when the server stays out of reach.
  const silent = !!error && !out;
  useEffect(() => {
    if (!hasHost()) return;
    if (!silent) return void sendToHost({ action: "offline", on: false });
    const timer = setTimeout(() => sendToHost({ action: "offline", on: true }), OFFLINE_AFTER_MS);
    return () => clearTimeout(timer);
  }, [silent]);

  // The server is reached through the VPN: when that is down, the app's own VPN page is the way out.
  const vpnPage = hasHost() && <button type="button" class="btn secondary" onClick={openVpnSection}>Open the VPN page</button>;
  let page: ComponentChildren = <main class="main"><p class="muted center" role="status">Loading…</p>{slow && vpnPage && <div class="center">{vpnPage}</div>}</main>;
  // Loading afresh keeps the address, and everything starts again with the new session.
  if (out) page = <SignIn onDone={() => location.reload()} />;
  else if (me) page = me.vpn_ready ? <Page me={me} onReach={(e) => setError(e)} /> : <SetupView user={me.user} csrf={me.csrf} />;
  else if (error) page = <main class="main"><div class="card pad flow"><p class="error" role="alert">{error}</p><div class="btn-row"><button type="button" class="btn" onClick={() => void load()}>Try again</button>{vpnPage}</div></div></main>;
  return (
    <>
      <Boundary name="page">{page}</Boundary>
      <Modals />
    </>
  );
}

export function start() {
  startCrashReports();
  if (IN_APP) document.documentElement.classList.add("in-app");
  render(<Boundary name="app"><App /></Boundary>, document.getElementById("app")!);
}
