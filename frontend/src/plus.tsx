// The + button: what can be made on the page that is open. A page marks its own add forms and buttons
// with data-plus="Label", or offers actions with usePlus(). A page with neither gets "Add a device".
import { X } from "lucide-preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { Plus } from "./icons";
import { goBack, navigate } from "./router";
import { connectRegistry } from "./views/docker/connect";
import { connectS3, connectSftp } from "./views/files/connect";
import { CHOICES } from "./views/network/domains/kinds";
import { type MenuAt, type MenuItem, PopMenu } from "./views/files/menu";

let offered: (() => MenuItem[]) | null = null;

/** Put this page's own actions in the + menu while it is open. */
export function usePlus(items: () => MenuItem[]) {
  const ref = useRef(items);
  ref.current = items;
  useEffect(() => {
    const read = () => ref.current();
    offered = read;
    return () => void (offered === read && (offered = null));
  }, []);
}

/** Bring a form into view and start it, or press the button that opens it. */
function start(el: HTMLElement) {
  if (el instanceof HTMLButtonElement) el.click();
  setTimeout(() => {
    el.scrollIntoView({ block: el.offsetHeight < innerHeight * 0.6 ? "center" : "start" });
    el.querySelector<HTMLElement>("input:not([type=hidden]):not([type=file]), select, textarea")?.focus({ preventScroll: true });
  }, 0);
}

/** Open a page and start the form on it with this label, once it is there. */
function startOn(path: string, label: string) {
  navigate(path);
  let tries = 0;
  const look = setInterval(() => {
    const el = document.querySelector<HTMLElement>(`[data-plus="${label}"]:not(:disabled)`);
    if (el) {
      clearInterval(look);
      start(el);
      return;
    }
    const own = offered?.().find((it) => it?.label === label);
    if (own) {
      clearInterval(look);
      own.run();
      return;
    }
    if (++tries > 40) clearInterval(look);
  }, 100);
}

// Pages that lead to other pages: what can be made one level down.
const BELOW: [RegExp, string, string | (() => void)][] = [
  // The same four as the Domains page's own "Add", on it and on the other VPN pages.
  ...CHOICES.map((c): [RegExp, string, () => void] => [/^\/network(\/|$)/, c.title, () => void import("./views/network/domains/add-window").then((m) => m.openAdd(c.id))]),
  [/^\/(apps|stacks)(\/|$)/, "Stack", "/stacks"],
  [/^\/(apps|stacks)(\/|$)/, "Check an address", () => void import("./views/docker/add").then((m) => m.openAddCheck())],
  [/^\/(apps|stacks)(\/|$)/, "Find what runs on your servers", () => void import("./views/docker/add").then((m) => m.openFind())],
  [/^\/(apps|stacks)(\/|$)/, "Registry", connectRegistry],
  [/^\/files/, "Cloud storage (S3)", connectS3],
  [/^\/files/, "SFTP server", connectSftp],
  [/^\/settings$/, "Connected app", "/settings/security"],
];

function actions(path: string): MenuItem[] {
  const own = offered?.() ?? [];
  const here = [...document.querySelectorAll<HTMLElement>("#main [data-plus]")].filter((el) => el.offsetParent);
  const labels = here.map((el) => el.dataset.plus!);
  const below = BELOW.filter(([at, label]) => at.test(path) && !labels.includes(label) && !own.some((it) => it?.label === label));
  return [
    ...own,
    ...(own.length && (here.length || below.length) ? [null] : []),
    ...here.map((el, i) => ({ label: labels[i], run: () => start(el) })),
    ...below.map(([, label, to]) => ({ label, run: () => (typeof to === "string" ? startOn(to, label) : to()) })),
  ];
}

export function PlusButton({ path }: { path: string }) {
  const [menu, setMenu] = useState<MenuAt | null>(null);
  useEffect(() => setMenu(null), [path]);
  if (path === "/add") {
    return (
      <button type="button" class="tb-btn go tb-add" aria-label="Close and go back" onClick={goBack}>
        <X size={16} strokeWidth={2.25} aria-hidden="true" /> <span>Close</span>
      </button>
    );
  }
  function press(e: MouseEvent) {
    if (menu) return setMenu(null);
    const items = actions(path);
    if (!items.length) return navigate("/add");
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    setMenu({ x: r.right - 220, y: r.bottom + 6, title: "Add", items: [{ label: "VPN device", run: () => navigate("/add") }, null, ...items] });
  }
  return (
    <>
      <button type="button" class="tb-btn go tb-add" aria-label="Add" aria-haspopup="menu" aria-expanded={!!menu} onPointerDown={(e) => menu && e.stopPropagation()} onClick={press}>
        <Plus size={16} strokeWidth={2.25} aria-hidden="true" /> <span>Add</span>
      </button>
      {menu && <PopMenu at={menu} onClose={() => setMenu(null)} />}
    </>
  );
}
