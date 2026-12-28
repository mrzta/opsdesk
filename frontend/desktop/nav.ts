// Where the app is: "#/" is Home, "#/m/<device id>" a machine, /desktop/app/... a page shared with the web interface.
// On the website, which shows the same screens on a computer, every place has its own address under /app.
import { useEffect, useState } from "preact/hooks";
import { IN_APP } from "../src/api";
import { BASE, currentPath, decode, navigate } from "../src/router";

export type Pane = "files" | "terminal";
/** `page` is a page's path ("/updates"), or "" on Home and on a machine; `tab` is the machine's open section. */
export type Place = { machine: string; tab: string; open: Pane | ""; page: string };

function pane(query = ""): Pane | "" {
  const open = new URLSearchParams(query).get("open");
  return open === "files" || open === "terminal" ? open : "";
}

function here(): Place {
  const on = location.pathname.startsWith(BASE + "/") && !location.hash.startsWith("#/") ? currentPath() : "/";
  const [, device, tab = ""] = /^\/devices\/(?!(?:map|proxmox)(?:\/|$))([^/]+)(?:\/(health|security|vpn|shares|settings))?$/.exec(on) ?? [];
  if (device) return { machine: decode(device), tab, open: pane(location.search), page: "" };
  if (on !== "/") return { machine: "", tab: "", open: "", page: on };
  const [path, query] = location.hash.slice(1).split("?");
  const id = /^\/m\/([^/]+)/.exec(path)?.[1] ?? "";
  let machine = id;
  try {
    machine = decodeURIComponent(id);
  } catch {
    machine = "";
  }
  return { machine, tab: "", page: "", open: pane(query) };
}

function go(hash: string) {
  const prev = (history.state as { depth?: number } | null)?.depth ?? 0;
  history.pushState({ depth: prev + 1 }, "", `/desktop/${hash}`);
  dispatchEvent(new PopStateEvent("popstate"));
}

export function goHome() {
  if (!IN_APP) return navigate("/");
  go("#/");
}

/** Open a machine; `open` also opens its files or a terminal. */
export function goMachine(id: string, open: Pane | "" = "") {
  if (!IN_APP) return navigate(`/devices/${encodeURIComponent(id)}${open ? `?open=${open}` : ""}`);
  go(`#/m/${encodeURIComponent(id)}${open ? `?open=${open}` : ""}`);
}

/** Open a shared page, "/updates" for example, in this window. */
export const openPage = navigate;

export function usePlace(): Place {
  const [place, set] = useState(here);
  useEffect(() => {
    const on = () => set(here());
    const hash = () => {
      // A notification's click only sets the hash, whatever page is open.
      if (IN_APP && location.hash === "#/files") {
        history.replaceState(history.state, "", `${BASE}/files`); // shared from another app
        dispatchEvent(new PopStateEvent("popstate"));
        return;
      }
      if (IN_APP && location.hash.startsWith("#/")) {
        history.replaceState(history.state, "", `/desktop/${location.hash}`);
        dispatchEvent(new PopStateEvent("popstate"));
        return;
      }
      on();
    };
    addEventListener("popstate", on);
    addEventListener("hashchange", hash);
    on(); // a redirect may have come before this was listening
    return () => {
      removeEventListener("popstate", on);
      removeEventListener("hashchange", hash);
    };
  }, []);
  return place;
}
