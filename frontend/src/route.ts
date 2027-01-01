// Where the person is, kept in the address after the #, so that every page, section and opened device can be linked:
// #overview, #devices, #devices?person=anna, #devices/lenovo, #people/anna, #exits, #settings/mail.
import { useEffect, useState } from "preact/hooks";

export const PAGES = { overview: "Overview", devices: "Devices", people: "People", exits: "Exit nodes", settings: "Settings" };
export type PageName = keyof typeof PAGES;
/** `item` is what is open on the page: a device, a person, or a section of the settings. */
export type Route = { page: PageName; item: string; query: string };

function plain(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return "";
  }
}

export function routeOf(hash: string): Route {
  const [path, query = ""] = hash.replace(/^#/, "").split("?");
  const [page, item = ""] = path.split("/");
  return page in PAGES ? { page: page as PageName, item: plain(item), query } : { page: "overview", item: "", query: "" };
}

export const linkTo = (page: PageName, item = "", query = "") => `#${page}${item && `/${encodeURIComponent(item)}`}${query && `?${query}`}`;

export function useRoute(): Route {
  const [at, setAt] = useState(() => routeOf(location.hash));
  useEffect(() => {
    const go = (e: HashChangeEvent) => {
      const now = routeOf(location.hash);
      // Opened from its own list: then closing it is going back.
      if (e.oldURL && now.item) {
        const was = routeOf(new URL(e.oldURL).hash);
        if (was.page === now.page && !was.item) history.replaceState({ fromList: true }, "");
      }
      setAt(now);
    };
    addEventListener("hashchange", go);
    return () => removeEventListener("hashchange", go);
  }, []);
  return at;
}

/** Close what is open on a page. Going back where that is possible keeps the browser's Back button free of closed windows. */
export function closeItem(at: Route) {
  if (routeOf(location.hash).item !== at.item) return; // closed already
  if ((history.state as { fromList?: boolean } | null)?.fromList) return history.back();
  history.replaceState(null, "", linkTo(at.page, "", at.query));
  dispatchEvent(new HashChangeEvent("hashchange"));
}
