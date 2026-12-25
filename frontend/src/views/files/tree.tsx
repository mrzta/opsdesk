// The Files navigation pane: a Windows-style folder tree in the same two groups as the first page.
// Folders load when a branch opens, so a big server or bucket is never listed up front.
import { ChevronRight, Database, Folder, HardDrive, Monitor, Plus, Server } from "lucide-preact";
import { type ComponentChildren, Fragment } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { read } from "../../api";
import { useLocation } from "../../router";
import { connectS3, connectSftp } from "./connect";
import { partOf } from "./part";
import { type S3Store, type SftpConn, sftpRoot, useMachines, useSaved } from "./places-model";
import { dragMoves, dropped, getDragged, hrefOf, paste, type Place, sameSpot, setDragged, type Spot, uploadInto, useChanged } from "./ops";
import { save, saved as stored } from "../../storage";
import { filesHref } from "../../types";
import { failText } from "../../crash";

const enc = encodeURIComponent;
const FLAT_FROM = 5; // folders deeper than this are not indented further, so their names keep room

/** Scroll a row into view inside the folder list only: the page itself stays where it is. */
function reveal(row: Element | null) {
  const list = row?.closest(".ftree");
  if (!row || !list) return;
  const l = list.getBoundingClientRect();
  const r = row.getBoundingClientRect();
  if (r.top < l.top + 8) list.scrollTop -= l.top + 8 - r.top;
  else if (r.bottom > l.bottom - 8) list.scrollTop += r.bottom - (l.bottom - 8);
}

type TreeNode = {
  id: string;
  label: string;
  href: string;
  icon: "drive" | "server" | "pc" | "bucket" | "folder";
  hint?: string;
  load?: () => Promise<TreeNode[]>; // present when the node can have folders under it
  match?: (path: string, search: URLSearchParams) => boolean;
  place?: Place; // a folder: files can be dropped on it, and it opens when you are inside it
};

type Listed = { path: string; entries: { kind: string; name: string }[] };
type S3Detail = { buckets: { name: string }[] };
type S3Listing = { listing: { folders: string[] } };

const sftpHref = (cid: string, path = "") => `/app/files/sftp/${enc(cid)}${path ? `?path=${enc(path)}` : ""}`;
const s3Href = (cid: string, bucket: string, prefix = "") =>
  `/app/files/s3/${enc(cid)}/b/${enc(bucket)}${prefix ? `?prefix=${enc(prefix)}` : ""}`;
const localHref = (path = "") => `/app/files/local${path ? `?path=${enc(path)}` : ""}`;

/** Folders on this server or an SFTP server. */
function diskFolders(spot: Spot, path: string): () => Promise<TreeNode[]> {
  return async () => {
    const r = await read<Listed>("files.list", { kind: spot.kind, cid: spot.cid, path });
    return r.entries
      .filter((e) => e.kind === "dir")
      .sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" }))
      .map((e) => {
        const at = `${path}${e.name}/`;
        return {
          id: `${spot.kind}:${spot.cid}:${at}`,
          label: e.name,
          href: hrefOf(spot, at),
          icon: "folder" as const,
          load: diskFolders(spot, at),
          place: { ...spot, prefix: at },
          match: (p: string, s: URLSearchParams) => `/app${p}` === hrefOf(spot) && `${(s.get("path") || "").replace(/\/+$/, "")}/` === at,
        };
      });
  };
}

function s3Folders(cid: string, bucket: string, prefix = ""): () => Promise<TreeNode[]> {
  return async () => {
    const r = await read<S3Listing>("s3.bucket", { cid, bucket, prefix, tab: "files" });
    return (r.listing?.folders ?? []).map((f) => ({
      id: `s3:${cid}:${bucket}:${f}`,
      label: f.replace(/\/$/, "").split("/").pop() || f,
      href: s3Href(cid, bucket, f),
      icon: "folder" as const,
      load: s3Folders(cid, bucket, f),
      place: { kind: "s3", cid, bucket, prefix: f },
      match: (p: string, s: URLSearchParams) =>
        p === `/files/s3/${enc(cid)}/b/${enc(bucket)}` && (s.get("prefix") || "") === f,
    }));
  };
}

function s3Buckets(cid: string): () => Promise<TreeNode[]> {
  return async () => {
    const r = await read<S3Detail>("s3.conn", { cid });
    return r.buckets.map((b) => ({
      id: `s3:${cid}:${b.name}`,
      label: b.name,
      href: s3Href(cid, b.name),
      icon: "bucket" as const,
      load: s3Folders(cid, b.name),
      place: { kind: "s3", cid, bucket: b.name, prefix: "" },
      match: (p: string, s: URLSearchParams) =>
        p === `/files/s3/${enc(cid)}/b/${enc(b.name)}` && !s.get("prefix"),
    }));
  };
}

function Glyph({ icon }: { icon: TreeNode["icon"] }) {
  const p = { size: 16, "aria-hidden": true as const };
  if (icon === "drive") return <HardDrive {...p} />;
  if (icon === "server") return <Server {...p} />;
  if (icon === "pc") return <Monitor {...p} />;
  if (icon === "bucket") return <Database {...p} />;
  return <Folder {...p} />;
}

function Branch({ node, depth, here, search, open: openByDefault, also }: {
  node: TreeNode;
  depth: number;
  here: string;
  search: URLSearchParams;
  open?: boolean;
  also?: boolean; // a second way into the machine above
}) {
  const [open, setOpen] = useState(!!openByDefault);
  const [kids, setKids] = useState<TreeNode[] | null>(null);
  const [error, setError] = useState("");
  const active = node.match ? node.match(here, search) : false;
  const row = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (active) reveal(row.current);
  }, [active]);
  const empty = !!kids && kids.length === 0; // nothing to open: no arrow

  useEffect(() => {
    if (!open || kids || !node.load) return;
    let live = true;
    node
      .load()
      .then((k) => live && (setError(""), setKids(k)))
      .catch((e) => live && setError(failText(e)));
    return () => {
      live = false;
    };
  }, [open, kids]);
  // Folders made, moved or deleted anywhere: read an open branch again.
  useChanged(() => {
    if (open && node.place && node.load) node.load().then((k) => (setError(""), setKids(k)), (e) => setError(failText(e)));
  });
  const p = node.place;
  const inside = !!p && !active && here === hrefOf(p).slice("/app".length) && `${search.get(p.kind === "s3" ? "prefix" : "path") || ""}/`.startsWith(p.prefix);
  useEffect(() => {
    if (inside) setOpen(true);
  }, [inside]);
  const [over, setOver] = useState(false);
  const drops = p
    ? {
        onDragOver: (e: DragEvent) => {
          const d = getDragged();
          if (d ? sameSpot(d, p) && d.items.some((i) => i.endsWith("/") && p.prefix.startsWith(i)) : !e.dataTransfer?.types.includes("Files")) return;
          e.preventDefault();
          e.dataTransfer!.dropEffect = d && dragMoves(e, p) ? "move" : "copy";
          setOver(true);
        },
        onDragLeave: () => setOver(false),
        onDrop: (e: DragEvent) => {
          e.preventDefault();
          setOver(false);
          const d = getDragged();
          if (d) void paste(d, p, dragMoves(e, p)), setDragged(null);
          else if (e.dataTransfer) void dropped(e.dataTransfer).then((ups) => uploadInto(p, ups));
        },
      }
    : {};

  // The full name when it is cut off, and the store's address when there is one.
  const titled = (e: Event) => {
    const a = e.currentTarget as HTMLAnchorElement;
    const label = a.querySelector(".tlabel");
    const cut = !!label && label.scrollWidth > label.clientWidth;
    a.title = [cut ? node.label : "", node.hint ?? ""].filter(Boolean).join("\n");
  };

  return (
    <li role="treeitem" aria-expanded={node.load && !empty ? open : undefined} aria-selected={active} class={`tnode${also ? " also" : ""}`}>
      <div ref={row} class={`trow${active ? " on" : ""}${over ? " drop" : ""}`} {...drops}>
        {node.load && !empty ? (
          <button
            type="button"
            class={`tchev${open ? " open" : ""}`}
            aria-label={`${open ? "Collapse" : "Expand"} ${node.label}`}
            onClick={() => setOpen(!open)}
          >
            <ChevronRight size={14} aria-hidden="true" />
          </button>
        ) : (
          <span class="tchev none" />
        )}
        <a href={node.href} aria-current={active ? "page" : undefined} onPointerEnter={titled} onFocus={titled}>
          <Glyph icon={node.icon} />
          <span class="tlabel">{node.label}</span>
        </a>
      </div>
      {open && node.load && !empty && (
        <ul role="group" class={`tgroup${depth + 1 > FLAT_FROM ? " flat" : ""}`}>
          {error && <li class="tnote error">{error}</li>}
          {!kids && !error && <li class="tnote">Loading…</li>}
          {kids?.map((k) => (
            <Branch key={k.id} node={k} depth={depth + 1} here={here} search={search} />
          ))}
        </ul>
      )}
    </li>
  );
}

function Section({ title, small, href, on, add, children }: { title: string; small?: string; href: string; on: boolean; add: [string, () => void]; children: ComponentChildren }) {
  return (
    <section class="tsec">
      <div class={`thead${on ? " on" : ""}`}>
        <h2><a href={href}>{title}{small && <> <small>{small}</small></>}</a></h2>
        <button type="button" class="tadd" aria-label={add[0]} title={add[0]} onClick={add[1]}>
          <Plus size={14} aria-hidden="true" />
        </button>
      </div>
      {children}
    </section>
  );
}

export function FilesTree() {
  const { path, search } = useLocation();
  const sftp = useSaved<SftpConn>("sftp.connections");
  const s3 = useSaved<S3Store>("s3.connections");
  const { machines, servers } = useMachines(sftp.data);
  const error = sftp.error || s3.error;

  const [shown, setShown] = useState(false); // phones: opened by the button
  useEffect(() => setShown(false), [path, search.toString()]);
  const nav = useRef<HTMLElement>(null);
  useEffect(() => {
    if (shown) reveal(nav.current?.querySelector(".trow.on") ?? null);
  }, [shown]);

  const local: TreeNode = {
    id: "local",
    label: machines[0].name,
    href: localHref(),
    icon: "drive",
    load: diskFolders({ kind: "local", cid: "", bucket: "" }, ""),
    place: { kind: "local", cid: "", bucket: "", prefix: "" },
    match: (p, s) => p === "/files/local" && !s.get("path"),
  };
  const activeS3 = (id: string) => path.startsWith(`/files/s3/${enc(id)}`);
  const activeSftp = (id: string) => path.startsWith(`/files/sftp/${enc(id)}`);

  const saved = (c: SftpConn, also: boolean) => (
    <Branch
      key={c.id}
      node={{
        id: `sftp:${c.id}`,
        label: also ? `SFTP: ${c.name}` : c.name,
        href: sftpHref(c.id),
        icon: "server",
        load: diskFolders({ kind: "sftp", cid: c.id, bucket: "" }, sftpRoot(c)),
        place: { kind: "sftp", cid: c.id, bucket: "", prefix: sftpRoot(c) },
        match: (p, s) => p === `/files/sftp/${enc(c.id)}` && !s.get("path"),
      }}
      depth={0}
      here={path}
      search={search}
      open={activeSftp(c.id)}
      also={also}
    />
  );

  return (
    <>
    <button type="button" class="ftree-open" aria-expanded={shown} onClick={() => setShown(!shown)}><Folder size={18} aria-hidden="true" /> {shown ? "Hide folders" : "All folders"}</button>
    <nav ref={nav} class={`ftree${shown ? " shown" : ""}`} aria-label="Files">
      {error && <p class="error" role="alert">{error}</p>}
      <Section title="Machines" href="/app/files" on={partOf(path) === "machines"} add={["Add an SFTP server", connectSftp]}>
        <ul role="tree" aria-label="Machines">
          {machines.map((m) => {
            const p = m.place;
            // A machine that can't be opened is named but not offered, unless you are already in it.
            const inside = !!p && path === filesHref(p).slice("/app".length);
            return (
              <Fragment key={m.key}>
                {m.key === "local" ? (
                  <Branch node={local} depth={0} here={path} search={search} />
                ) : p && (m.href || inside) ? (
                  <Branch
                    node={{
                      id: `${p.kind}:${m.key}`,
                      label: m.name,
                      href: filesHref(p),
                      icon: p.kind === "app" ? "pc" : "server",
                      load: diskFolders({ kind: p.kind, cid: p.cid, bucket: "" }, p.prefix),
                      place: { ...p, bucket: "" },
                      match: (at, s) => `/app${at}` === filesHref(p) && ["", "/"].includes(s.get("path") || ""),
                    }}
                    depth={0}
                    here={path}
                    search={search}
                  />
                ) : (
                  <li role="treeitem" class="tnote">{m.name}: {m.state?.text ?? "not available"}</li>
                )}
                {m.sftp.map((c) => saved(c, true))}
              </Fragment>
            );
          })}
        </ul>
        {servers.length > 0 && (
          <>
            <h3 class="tsub">Other servers, over SFTP</h3>
            <ul role="tree" aria-label="Other servers, over SFTP">{servers.map((c) => saved(c, false))}</ul>
          </>
        )}
      </Section>
      <Section title="Cloud storage" small="S3" href="/app/files/s3" on={partOf(path) === "cloud"} add={["Add cloud storage", connectS3]}>
        <ul role="tree" aria-label="Cloud storage">
          {s3.data?.length === 0 && <li class="tnote">No cloud storage yet</li>}
          {s3.data?.map((c) => (
            <Branch
              key={c.id}
              node={{
                id: `s3:${c.id}`,
                label: c.name,
                href: `/app/files/s3/${enc(c.id)}`,
                icon: "server",
                load: s3Buckets(c.id),
                match: (p) => p === `/files/s3/${enc(c.id)}`,
              }}
              depth={0}
              here={path}
              search={search}
              open={activeS3(c.id)}
            />
          ))}
        </ul>
      </Section>
    </nav>
    </>
  );
}

const WIDTH_KEY = "opsdesk.files.treeWidth";
const MIN_W = 220;
const MAX_W = 560;
const DEFAULT_W = 272;

/** The folder list's right edge: drag it, or use the arrow keys, to make the list wider. The width is
 *  kept in this browser; a double-click puts it back. Set through the DOM: the policy allows no inline styles. */
export function TreeEdge({ shell }: { shell: { current: HTMLElement | null } }) {
  const saved = Number(stored(WIDTH_KEY)) || 0;
  const [width, setWidth] = useState(saved ? Math.min(MAX_W, Math.max(MIN_W, saved)) : DEFAULT_W);
  const now = useRef(width);
  now.current = width;
  const most = () => Math.max(MIN_W, Math.min(MAX_W, (shell.current?.clientWidth ?? 1200) - 420));
  useEffect(() => {
    const el = shell.current;
    if (!el) return;
    if (width === DEFAULT_W) el.style.removeProperty("--tree-w");
    else el.style.setProperty("--tree-w", `${width}px`);
  }, [width]);
  const set = (w: number, keep = true) => {
    const next = Math.round(Math.min(most(), Math.max(MIN_W, w)));
    setWidth(next);
    if (keep) save(WIDTH_KEY, String(next));
  };
  const drag = (e: PointerEvent) => {
    const el = e.currentTarget as HTMLElement;
    const left = shell.current?.getBoundingClientRect().left ?? 0;
    e.preventDefault();
    el.setPointerCapture(e.pointerId);
    const move = (m: PointerEvent) => set(m.clientX - left, false);
    const up = () => {
      el.removeEventListener("pointermove", move);
      el.removeEventListener("pointerup", up);
      el.removeEventListener("pointercancel", up);
      save(WIDTH_KEY, String(now.current));
    };
    el.addEventListener("pointermove", move);
    el.addEventListener("pointerup", up);
    el.addEventListener("pointercancel", up);
  };
  const keys = (e: KeyboardEvent) => {
    const step = e.shiftKey ? 64 : 16;
    const to = { ArrowLeft: width - step, ArrowRight: width + step, Home: MIN_W, End: most() }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    set(to);
  };
  return (
    <div
      class="tedge"
      role="separator"
      aria-orientation="vertical"
      aria-label="Width of the folder list"
      aria-valuemin={MIN_W}
      aria-valuemax={MAX_W}
      aria-valuenow={width}
      tabIndex={0}
      title="Drag to change the width. Double-click to reset."
      onPointerDown={drag}
      onKeyDown={keys}
      onDblClick={() => {
        save(WIDTH_KEY, "");
        setWidth(DEFAULT_W);
      }}
    />
  );
}
