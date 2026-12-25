// Every page and its address, for both frames: the web interface (app.tsx) and the Windows app (desktop/).
import { useEffect } from "preact/hooks";
import { Boundary } from "./boundary";
import { page } from "./lazy";
import { BASE, decode } from "./router";
import { OverviewView } from "./views/overview";

const AlertView = page(() => import("./views/alert/alert").then((m) => m.AlertView));
const AskView = page(() => import("./views/ask/ask").then((m) => m.AskView));
const TimelineView = page(() => import("./views/activity/timeline").then((m) => m.TimelineView));
const LogsView = page(() => import("./views/activity/logs").then((m) => m.LogsView));
const HomeView = page(() => import("./views/network/home").then((m) => m.HomeView));
const AddView = page(() => import("./views/add").then((m) => m.AddView));
const DeviceView = page(() => import("./views/device").then((m) => m.DeviceView));
const DevicesView = page(() => import("./views/devices").then((m) => m.DevicesView));
const DockerView = page(() => import("./views/docker").then((m) => m.DockerView));
const ProxmoxView = page(() => import("./views/proxmox/web").then((m) => m.ProxmoxView));
const FilesView = page(() => import("./views/files").then((m) => m.FilesView));
const BackupsView = page(() => import("./views/backups").then((m) => m.BackupsView));
const VaultView = page(() => import("./views/vault").then((m) => m.VaultView));
const SettingsView = page(() => import("./views/settings/route").then((m) => m.SettingsView));
const NetworkView = page(() => import("./views/network").then((m) => m.NetworkView));
const DomainsRoute = page(() => import("./views/network/domains").then((m) => m.DomainsRoute));
const ServiceView = page(() => import("./views/services/detail").then((m) => m.ServiceView));
const UpdatesView = page(() => import("./views/updates").then((m) => m.UpdatesView));
const SecurityPage = page(() => import("./views/security/page").then((m) => m.SecurityPage));
const MadeStacks = page(() => import("./views/docker/made").then((m) => m.MadeStacks));

/** Pages that lay themselves out over the whole width. */
export const isWide = (path: string) =>
  ["/", "/devices", "/devices/map", "/settings", "/settings/security/opsdesk", "/activity", "/activity/logs"].includes(path) || /^\/(updates|ask|backups|apps\/made|network|devices\/proxmox)(\/|$)/.test(path);

// Addresses that moved, old -> new: links in messages already sent to a phone must keep working.
const MOVED: [RegExp, string][] = [
  [/^\/network\/services$/, "/apps"],
  [/^\/network\/services\/(.+)$/, "/apps/checks/$1"],
  [/^\/network\/home$/, "/devices/map"],
  [/^\/network\/(exits|lan)$/, "/network/vpn/$1"],
  [/^\/network\/online$/, "/network/domains/online"],
  [/^\/stacks(\/[^/]+)?$/, "/apps/made$1"],
  [/^\/docker$/, "/apps/containers"],
  [/^\/docker\/(containers|stacks|registries)(\/.*)?$/, "/apps/$1$2"],
  [/^\/docker\/(.+)$/, "/apps/registries/$1"],
  [/^\/proxmox(\/.*)?$/, "/devices/proxmox$1"],
  [/^\/(files\/)?vault(\/.*)?$/, "/passwords"],
  [/^\/activity\/reports$/, "/activity"],
  [/^\/(updates\/)?security\/opsdesk$/, "/settings/security/opsdesk"],
  [/^\/security(\/.*)?$/, "/updates/security$1"],
  [/^\/updates\/rules$/, "/updates/schedule"],
  [/^\/updates\/server\/([^/]+)$/, "/updates?server=$1"],
  [/^\/devices\/([^/]+)\/updates$/, "/updates?server=$1"],
  [/^\/settings\/integrations\/registry(\/.*)?$/, "/apps/registries$1"],
  [/^\/settings\/integrations\/s3(\/.*)?$/, "/files/s3$1"],
  [/^\/apps\/(?!(?:checks|containers|stacks|made|registries)(?:\/|$)).*$/, "/apps"],
];

/** The page at this address, in its own crash boundary: a failing page leaves the menu working, and
 * the message goes when another page is opened. */
export function View({ path }: { path: string }) {
  return (
    <Boundary name="page" reset={path}>
      <Route path={path} />
    </Boundary>
  );
}

function Route({ path }: { path: string }) {
  const moved = MOVED.find(([from]) => from.test(path));
  if (moved) return <Moved to={path.replace(moved[0], moved[1])} />;
  if (path === "/") return <OverviewView />;
  if (path === "/add") return <AddView />;
  if (path === "/updates/security") return <SecurityPage />;
  if (path === "/updates" || path.startsWith("/updates/")) return <UpdatesView path={path} />;
  if (path === "/devices") return <DevicesView />;
  if (path === "/devices/map") return <HomeView />;
  if (path === "/devices/proxmox" || path.startsWith("/devices/proxmox/")) return <ProxmoxView path={path} />;
  if (path.startsWith("/devices/")) {
    const rest = path.slice("/devices/".length);
    const slash = rest.indexOf("/");
    const id = decode(slash === -1 ? rest : rest.slice(0, slash));
    const tab = slash === -1 ? "" : decode(rest.slice(slash + 1));
    return <DeviceView key={id} id={id} tab={tab} />; // one device's notes and errors never follow to the next
  }
  const check = /^\/apps\/checks\/(svc-[0-9a-f]{8})$/.exec(path);
  if (check) return <ServiceView id={check[1]} key={check[1]} />;
  if (path.startsWith("/alerts/")) return <AlertView id={decode(path.slice("/alerts/".length))} key={path} />;
  if (path === "/ask" || path.startsWith("/ask/")) return <AskView id={path.slice("/ask/".length)} />;
  if (path === "/apps/made" || path.startsWith("/apps/made/")) return <MadeStacks path={path} />;
  if (path === "/apps" || /^\/apps\/(containers|stacks|registries)(\/|$)/.test(path)) return <DockerView path={path} />;
  if (path === "/network/domains/online") return <NetworkView part="domains/online" />;
  if (path === "/network/domains" || path.startsWith("/network/domains/")) {
    const rest = path.slice("/network/domains".length).split("/").filter(Boolean).map(decode);
    return <DomainsRoute name={rest[0] ?? ""} tab={rest[1] ?? ""} />;
  }
  if (path === "/network" || path.startsWith("/network/")) return <NetworkView part={path.slice("/network/".length)} />;
  if (path === "/passwords") return <VaultView />;
  if (path === "/backups" || path.startsWith("/backups/")) return <BackupsView path={path} />;
  if (path === "/files" || path.startsWith("/files/")) return <FilesView path={path} />;
  if (path === "/activity") return <TimelineView />;
  if (path === "/activity/logs") return <LogsView />;
  if (path === "/settings" || path.startsWith("/settings/")) return <SettingsView part={path.slice("/settings/".length)} />;
  return (
    <>
      <h1>Page not found</h1>
      <p><a href="/app">Go to Home</a></p>
    </>
  );
}

/** An old address that still works: the page it became opens in its place, so Back does not return here. */
function Moved({ to }: { to: string }) {
  useEffect(() => {
    const join = (url: string, more: string) => (more ? url + (url.includes("?") ? "&" : "?") + more : url);
    const url = join(BASE + to, location.search.slice(1));
    // #policy was the old server page's policy form: the row opens with it unfolded.
    history.replaceState(history.state, "", location.hash === "#policy" ? join(url, "manage=1") : url + location.hash);
    dispatchEvent(new PopStateEvent("popstate"));
  }, [to]);
  return null;
}
