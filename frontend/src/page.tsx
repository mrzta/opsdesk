// The console: the menu, and one page beside it. On a phone the menu is a bar at the bottom.
import { Globe, LayoutGrid, LogOut, MonitorSmartphone, RefreshCw, Settings as Gear, TriangleAlert, Users } from "lucide-preact";
import { useEffect, useRef } from "preact/hooks";
import { type Session, signOut } from "./api";
import { Boundary } from "./boundary";
import { readDevices, readHost, readLinks, readPeople, usePoll } from "./data";
import { Devices } from "./devices";
import { Exits } from "./exits";
import { Overview, waiting } from "./overview";
import { Mark, Notes, Notice } from "./parts";
import { People } from "./people";
import { linkTo, PAGES, type PageName, useRoute } from "./route";
import { sectionOf, Settings } from "./settings";

const MENU: [PageName, typeof Globe][] = [["overview", LayoutGrid], ["devices", MonitorSmartphone], ["people", Users], ["exits", Globe], ["settings", Gear]];

export function Page({ me, onReach }: { me: Session; onReach: (error: string) => void }) {
  const devices = usePoll(readDevices, 4);
  const links = usePoll(readLinks, 15);
  const people = usePoll(readPeople, 15);
  const host = usePoll(readHost, 300).data ?? "";
  const reload = () => Promise.all([devices.again(), links.again(), people.again()]);
  useEffect(() => onReach(devices.error && links.error ? devices.error : ""), [devices.error, links.error]);

  const at = useRoute();
  const main = useRef<HTMLElement>(null);
  const began = useRef(false);
  const place = at.page === "settings" ? `settings/${sectionOf(at.item)}` : at.page;
  useEffect(() => {
    document.title = `${PAGES[at.page]} · OpsDesk VPN`;
    if (!began.current) return void (began.current = true);
    scrollTo(0, 0); // another page, and not only something opened on this one
    main.current?.querySelector<HTMLElement>("[tabindex='-1']")?.focus({ preventScroll: true });
  }, [place]);

  const wait = waiting(devices.data ?? [], people.data ?? [], links.data);
  const account = me.user && me.user !== "internal" ? me.user : "";
  const errors = [devices.error, links.error, people.error].filter((e, i, all) => e && all.indexOf(e) === i && !(at.page === "overview" && e === devices.error)); // the overview says that one itself
  const shared = { devices: devices.data, people: people.data, links: links.data, reload, at };
  return (
    <div class="shell">
      <header class="bar">
        <Mark /><strong>OpsDesk VPN</strong>
        {account && <button type="button" class="icon" aria-label="Sign out" title="Sign out" onClick={() => void signOut()}><LogOut size={18} aria-hidden="true" /></button>}
      </header>
      <nav class="rail" aria-label="Pages">
        <div class="brand"><Mark /><span><strong>OpsDesk VPN</strong><small>{host || "\u00a0"}</small></span></div>
        {MENU.map(([to, Icon]) => (
          <a key={to} href={linkTo(to)} aria-current={at.page === to ? "page" : undefined}>
            <Icon size={18} aria-hidden="true" /><span>{PAGES[to]}</span>
            {to === "overview" && !!wait && <b title="Waiting for you">{wait}<span class="unseen"> waiting for you</span></b>}
          </a>
        ))}
        {account && <div class="account"><span>{account}</span><button type="button" class="icon" aria-label="Sign out" title="Sign out" onClick={() => void signOut()}><LogOut size={16} aria-hidden="true" /></button></div>}
      </nav>
      <main class="content" ref={main}>
        {errors.map((e) => (
          <div class="card" role="alert" key={e}>
            <Notice tone="bad" icon={<TriangleAlert size={18} aria-hidden="true" />} title={e} act={<button type="button" class="btn secondary" onClick={() => void reload()}><RefreshCw size={16} aria-hidden="true" />Try again</button>}>{devices.data ? "This page shows what the server said last, and keeps trying." : "This page keeps trying by itself."}</Notice>
          </div>
        ))}
        <Boundary name={at.page} reset={place}>
          {at.page === "overview" && <Overview {...shared} host={host} error={devices.error} />}
          {at.page === "devices" && <Devices {...shared} />}
          {at.page === "people" && <People {...shared} devices={devices.data ?? []} />}
          {at.page === "exits" && <Exits {...shared} devices={devices.data ?? []} host={host} />}
          {at.page === "settings" && <Settings at={at} />}
        </Boundary>
      </main>
      <Notes />
    </div>
  );
}
