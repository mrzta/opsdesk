// Pages loaded when they are opened, so the first page comes up sooner. The rest are fetched quietly
// a few seconds later, so opening them is immediate.
import type { ComponentType } from "preact";
import { useEffect, useState } from "preact/hooks";
import { Skeleton } from "./ui";
import { reloadOnce } from "./crash";

const waiting: (() => Promise<unknown>)[] = [];

export function page<P extends object>(load: () => Promise<ComponentType<P>>): ComponentType<P> {
  let ready: ComponentType<P> | null = null;
  const get = () => load().then((c) => (ready = c));
  waiting.push(get);
  return function Page(props: P) {
    const [, loaded] = useState(0);
    const [failed, setFailed] = useState(false);
    useEffect(() => {
      if (ready) return;
      let here = true;
      get().then(() => here && loaded(1), () => here && !reloadOnce() && setFailed(true));
      return () => {
        here = false;
      };
    }, []);
    if (ready) {
      const View = ready;
      return <View {...props} />;
    }
    if (!failed) return <Skeleton rows={4} label="Opening the page" />;
    return (
      <>
        <p class="error" role="alert">This page could not be loaded. Check your connection, then reload the page.</p>
        <button type="button" class="btn" onClick={() => location.reload()}>Try again</button>
      </>
    );
  };
}

/** Fetch the other pages one after another, once the first one is up. */
export function fetchPagesSoon() {
  setTimeout(async () => {
    // A page that fails here says so itself when it is opened (and then loads the new version once).
    for (const get of waiting) await get().catch((e) => console.warn("[opsdesk] page not fetched ahead", e));
  }, 4000);
}
