// On a phone a list and the chosen item take turns. The item is one step further, so Back returns to the list.
import { useLayoutEffect, useRef } from "preact/hooks";
import { BASE, currentPath } from "../../../src/router";
import { onPhone } from "../../bridge";

const told = () => dispatchEvent(new PopStateEvent("popstate"));

/** This step is an item opened from its list. */
export const overList = () => !!(history.state as { opsdeskItem?: boolean } | null)?.opsdeskItem;

/** Open an item as a step of its own. `list` is the path of the list it belongs to. */
export function openItem(path: string, list: string) {
  history.pushState({ opsdeskItem: currentPath() === list }, "", BASE + path);
  told();
}

/** Back to the list: a step back when the item was opened from it, else the list takes the item's place. */
export function closeItem(list: string) {
  if (overList()) return history.back();
  history.replaceState(null, "", BASE + list);
  told();
}

/** An opened item starts at its top (or at `top`, when more is above it); the list, "", comes back where it was.
 * Does nothing above 600 px. */
export function useItemScroll(item: string, top?: { current: HTMLElement | null }) {
  const place = useRef(0);
  useLayoutEffect(() => {
    const main = document.getElementById("main");
    if (!main || !onPhone()) return;
    if (item) {
      if (top?.current) top.current.scrollIntoView({ block: "start" });
      else main.scrollTop = 0;
      return;
    }
    main.scrollTop = place.current;
    const keep = () => void (place.current = main.scrollTop);
    main.addEventListener("scroll", keep, { passive: true });
    return () => main.removeEventListener("scroll", keep);
  }, [item]);
}
