// The website on a computer: the same frame and screens as the Windows app, served at /app. Phones and tablets
// get the layout in src/app.tsx; the server picks (opsdesk/web/blueprints/webapp.py).
import { render } from "preact";
import { useCallback, useEffect, useState } from "preact/hooks";
import { forgetPlans, session, type Session } from "../src/api";
import { ModeToggle } from "../src/app";
import { Boundary } from "../src/boundary";
import { APP_NAME } from "../src/brand";
import { failText, startCrashReports } from "../src/crash";
import { InstallBar, InstallLink } from "../src/install";
import { fetchPagesSoon } from "../src/lazy";
import { Modals } from "../src/modal";
import { ProgressTray } from "../src/progress";
import { keepPush, PushBar } from "../src/push";
import { currentPath, onLinkClick, usePath } from "../src/router";
import { loadServerScheme } from "../src/scheme";
import { useDevices } from "../src/store";
import { startTransfers } from "../src/transfers";
import { OverviewView } from "../src/views/overview";
import { SetupView } from "../src/views/setup";
import { TerminalMenu, TerminalPage } from "../src/views/terminal";
import { usePlace } from "./nav";
import { Palette, usePaletteKey } from "./palette";
import { screenFor } from "./screens";
import { menuLabel, Shell } from "./shell";
import "./web-styles";
import "./web.css";
import "./theme.css";
import "./desktop.css";
import "./palette.css";
import "./depth.css";
import "./colours.css";
import "./hover.css";
import "./site.css";

const Home = () => <div class="web dk-web"><div class="main wide"><OverviewView /></div></div>;

function Foot({ me }: { me: Session }) {
  const named = me.user && me.user !== "internal";
  return (
    <>
      <ModeToggle />
      <span><InstallLink />{named ? `${me.user} · ` : ""}OpsDesk {me.app_version}</span>
      {named && (
        <form method="post" action="/logout" onSubmit={forgetPlans}>
          <input type="hidden" name="csrf" value={me.csrf} />
          <button class="btn-link">Sign out</button>
        </form>
      )}
    </>
  );
}

function Site() {
  const [me, setMe] = useState<Session | null>(null);
  const [error, setError] = useState("");
  const [finding, setFinding] = useState(false);
  const path = usePath();
  const place = usePlace();
  const { devices } = useDevices();
  usePaletteKey(useCallback(() => setFinding((open) => !open), []));
  useEffect(() => {
    session().then((s) => {
      setMe(s);
      void loadServerScheme();
      startTransfers();
      fetchPagesSoon();
      void keepPush().catch((e) => console.warn("notifications not renewed", e));
    }, (e) => setError(failText(e)));
  }, []);
  const machine = place.machine && (devices.find((d) => d.id === place.machine)?.name ?? place.machine);
  useEffect(() => {
    if (path !== "/terminal") document.title = `${machine || menuLabel(place.page)} · ${APP_NAME}`;
  }, [path, machine, place.page]);
  if (error) return <div class="web dk-web"><div class="main"><p class="error" role="alert">{error}</p><button type="button" class="btn" onClick={() => location.reload()}>Try again</button></div></div>;
  if (!me) return null;
  // One time, on a new server: nothing else works before there is a VPN, so nothing else is shown.
  if (!me.vpn_ready) return <Boundary name="setup"><div class="dk-main web dk-web dk-setup"><SetupView user={me.user} csrf={me.csrf} /></div></Boundary>;
  if (currentPath() === "/terminal") return <Boundary name="terminal"><div class="dk-main web dk-web"><TerminalPage /></div></Boundary>;
  return (
    <>
      <Shell onSearch={() => setFinding(true)} site={{ Home, tools: <TerminalMenu />, bars: <><InstallBar /><PushBar /></>, foot: <Foot me={me} /> }} />
      <Boundary name="palette" reset={finding}><Palette open={finding} onClose={() => setFinding(false)} /></Boundary>
      <Boundary name="progress"><ProgressTray /></Boundary>
      <div class={place.page && !screenFor(place.page) ? "web dk-windows" : "dk-windows"} onClick={onLinkClick}><Modals /></div>
    </>
  );
}

startCrashReports();
render(<Boundary name="app"><Site /></Boundary>, document.getElementById("app")!);
