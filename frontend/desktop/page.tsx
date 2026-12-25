// A page shared with the web interface, in the app's own window and colours. Its styles count only inside .web.
import { useEffect, useRef } from "preact/hooks";
import { isWide, View } from "../src/pages";
import { TerminalPage } from "../src/views/terminal";
import { Boundary } from "../src/boundary";
import "./web-styles";
import "./web.css";

export function WebPage({ path, hidden = false }: { path: string; hidden?: boolean }) {
  const main = useRef<HTMLElement>(null);
  const place = path.split("/").slice(0, 3).join("/");
  useEffect(() => main.current?.scrollTo(0, 0), [place]);
  if (path === "/terminal") return <div class="dk-main web dk-web" hidden={hidden}><Boundary name="terminal"><TerminalPage /></Boundary></div>;
  return (
    <main class="dk-main web dk-web" id="main" tabIndex={-1} ref={main} hidden={hidden}>
      <div class={isWide(path) ? "main wide" : "main"}><View path={path} /></div>
    </main>
  );
}
