// Path routing under /app: no hash routes, the server serves /app/* as this page.
// The Windows app shows the same pages under /desktop/app; links are written /app/... everywhere.
import { useEffect, useState } from "preact/hooks";

const LINK = "/app";
export const BASE = location.pathname.startsWith("/desktop/") ? "/desktop/app" : LINK;

export function currentPath(): string {
  const p = location.pathname.startsWith(BASE) ? location.pathname.slice(BASE.length) : "/";
  return p || "/";
}

// Each history entry carries how many pages of the app lie before it, so Back and Forward keep it right.
const depth = (): number => (history.state as { depth?: number } | null)?.depth ?? 0;

/** The page before this one, or Overview when the app was opened here. */
export function goBack() {
  if (depth() > 0) history.back();
  else navigate("/");
}

// A page with typed text that is not saved yet asks before it is left: by a link, a menu or Back.
type Guard = { path: string; hash: string; url: string; state: unknown; ask: () => Promise<boolean> };
let guard: Guard | null = null;
let asking = false;

/** Ask before the current page is left, until the returned function is called. */
export function guardLeave(ask: () => Promise<boolean>): () => void {
  const mine = { path: location.pathname, hash: location.hash, url: location.pathname + location.search + location.hash, state: history.state, ask };
  guard = mine;
  return () => {
    if (guard === mine) guard = null;
  };
}

// Added before any page listens, so a held-back change of page is not seen by them.
addEventListener("popstate", (e) => {
  const held = guard;
  if (!held || (location.pathname === held.path && location.hash === held.hash)) return;
  e.stopImmediatePropagation();
  const byBrowser = e.isTrusted; // Back or Forward; otherwise the app has just added the new page itself
  const to = location.href;
  const state = history.state;
  if (byBrowser) history.pushState(held.state, "", held.url);
  else history.back();
  if (asking) return;
  asking = true;
  void held.ask().then((leave) => {
    if (!leave) return;
    if (guard === held) guard = null;
    if (byBrowser) return history.back();
    history.pushState(state, "", to);
    dispatchEvent(new PopStateEvent("popstate"));
  }).finally(() => {
    asking = false;
  });
}, true);

/** Go to a page: at once, with a short cross-fade where the browser has one. */
export function navigate(to: string) {
  if (to.startsWith(LINK + "/")) to = to.slice(LINK.length); // links built as /app/... work too
  const samePage = to.split("?")[0].split("/").slice(0, 3).join("/") === currentPath().split("/").slice(0, 3).join("/");
  const go = () => {
    history.pushState({ depth: depth() + 1 }, "", BASE + to);
    dispatchEvent(new PopStateEvent("popstate"));
    if (!samePage) scrollTo(0, 0); // a tab of the same page keeps its place
  };
  const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (calm || !("startViewTransition" in document)) return go();
  document.startViewTransition(async () => {
    go();
    await new Promise((r) => setTimeout(r, 16)); // Preact renders just after the event
  });
}

export function usePath(): string {
  const [path, setPath] = useState(currentPath());
  useEffect(() => {
    const on = () => setPath(currentPath());
    addEventListener("popstate", on);
    on(); // a redirect may have come before this was listening
    return () => removeEventListener("popstate", on);
  }, []);
  return path;
}

/** Path and query string, updating when the query changes too (tabs inside a page). */
export function useLocation(): { path: string; search: URLSearchParams } {
  const [loc, setLoc] = useState(() => ({ path: currentPath(), search: new URLSearchParams(location.search) }));
  useEffect(() => {
    const on = () => setLoc({ path: currentPath(), search: new URLSearchParams(location.search) });
    addEventListener("popstate", on);
    if (currentPath() !== loc.path || location.search !== (loc.search.size ? `?${loc.search}` : "")) on();
    return () => removeEventListener("popstate", on);
  }, []);
  return loc;
}

/** Same-origin links inside /app route in the page; the rest load normally. */
export function onLinkClick(e: MouseEvent) {
  const a = (e.target as Element | null)?.closest?.("a");
  if (!a || a.target === "_blank" || a.hasAttribute("download") || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
  const href = a.getAttribute("href") ?? "";
  if (href.startsWith(LINK + "/") || href === LINK) {
    e.preventDefault();
    navigate(href.slice(LINK.length) || "/");
  }
}

/** The query string of the current page, kept current when it changes without a path change. */
export function useSearch(): string {
  const [search, setSearch] = useState(location.search);
  useEffect(() => {
    const on = () => setSearch(location.search);
    addEventListener("popstate", on);
    return () => removeEventListener("popstate", on);
  }, []);
  return search;
}

/** Change the query string in place (no new history entry) and tell the views. */
export function replaceSearch(params: Record<string, string>) {
  const q = new URLSearchParams(params);
  for (const [k, v] of [...q]) if (!v) q.delete(k);
  history.replaceState(history.state, "", location.pathname + (q.size ? `?${q}` : ""));
  dispatchEvent(new PopStateEvent("popstate"));
}

/** decodeURIComponent for addresses people can mistype: a bad % is kept as it is. */
export function decode(part: string): string {
  try {
    return decodeURIComponent(part);
  } catch {
    return part;
  }
}
