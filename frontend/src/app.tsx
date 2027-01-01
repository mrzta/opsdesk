// Starts the page.
import { type ComponentChildren, render } from "preact";
import { useEffect, useState } from "preact/hooks";
import { session, type Session } from "./api";
import { Boundary } from "./boundary";
import { failText, startCrashReports } from "./crash";
import { Modals } from "./modal";
import { Page } from "./page";
import { Mark } from "./parts";
import { SetupView } from "./setup";
import { TwoFactorFirst } from "./signin-windows";
import "./style.css";

function App() {
  const [me, setMe] = useState<Session | null>(null);
  const [error, setError] = useState("");
  const load = () => session().then((s) => (setMe(s), setError("")), (e) => setError(failText(e)));
  useEffect(() => {
    document.title = "OpsDesk VPN";
    void load();
  }, []);
  useEffect(() => {
    if (me) return;
    const timer = setInterval(() => void load(), 5000); // the server may only be starting
    return () => clearInterval(timer);
  }, [!!me]);

  let page: ComponentChildren = <main class="main alone"><p class="brand"><Mark />OpsDesk VPN</p><p class="muted center" role="status">Loading…</p></main>;
  if (me && !me.two_factor) page = <TwoFactorFirst />;
  else if (me) page = me.vpn_ready ? <Page me={me} onReach={(e) => setError(e)} /> : <SetupView user={me.user} csrf={me.csrf} />;
  else if (error) page = <main class="main alone"><p class="brand"><Mark />OpsDesk VPN</p><div class="card pad flow"><h1>No connection to the server</h1><p role="alert">{error}</p><p class="muted">This page keeps trying by itself.</p><div class="btn-row"><button type="button" class="btn" onClick={() => void load()}>Try again</button></div></div></main>;
  return (
    <>
      <Boundary name="page">{page}</Boundary>
      <Modals />
    </>
  );
}

export function start() {
  startCrashReports();
  render(<Boundary name="app"><App /></Boundary>, document.getElementById("app")!);
}
