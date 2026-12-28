// The Overview's carousel: your servers in 3D, a live look at the network, the daily news and the world news.
// Native scrolling with snap points; nothing moves by itself. A failed read only affects its own slide.
import type { ComponentChildren } from "preact";
import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { call, read } from "../../api";
import { ago, bytes, rate } from "../../format";
import { useSteadyRates } from "../../steady";
import { useDevices, useNetwork, useServices } from "../../store";
import type { Device } from "../../types";
import type { Links } from "../network/exits";
import { Servers3d } from "./servers";

type Daily = {
  news: null | {
    at: number;
    source: "ai" | "plain";
    lines: string[];
    figures: { data: number; data_change: number | null; addresses: number; countries: number; banned: number | null; banned_change: number | null; updates: number; updates_servers: number };
    from: { name: string; count: number }[];
    banned_from: { name: string; count: number }[];
  };
  ai_why: string;
  state: "idle" | "writing" | "failed";
  reason: string;
};
type World = { items: { title: string; summary: string; url: string; at: number }[]; source: string; updated: number; error: string };

const REFRESH = 15 * 60 * 1000;
const AGAIN = 5000;
const AGAIN_MAX = 6;

const clock = (t: number) => new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
const day = (t: number) => {
  const d = new Date(t * 1000), now = new Date();
  if (d.toDateString() === now.toDateString()) return "today";
  now.setDate(now.getDate() - 1);
  return d.toDateString() === now.toDateString() ? "yesterday" : d.toLocaleDateString([], { weekday: "long" });
};
const reduced = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** Reads once, then every 15 minutes while the page is open. `again` says when to ask once more after a short wait. */
function useFeed<T>(op: string, again?: (r: T) => boolean, againMs = AGAIN, againMax = AGAIN_MAX) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState("");
  const [turn, setTurn] = useState(0);
  useEffect(() => {
    let live = true, timer = 0, tries = 0, last = 0;
    const run = () => {
      last = Date.now();
      read<T>(op).then(
        (r) => {
          if (!live) return;
          setData(r);
          setError("");
          if (again?.(r) && tries++ < againMax) timer = window.setTimeout(run, againMs);
        },
        () => live && setError("This could not be loaded just now."),
      );
    };
    run();
    const every = setInterval(() => {
      if (document.hidden) return;
      tries = 0;
      clearTimeout(timer);
      run();
    }, REFRESH);
    const onVis = () => { if (!document.hidden && Date.now() - last > REFRESH) { tries = 0; clearTimeout(timer); run(); } };
    document.addEventListener("visibilitychange", onVis);
    return () => {
      live = false;
      clearTimeout(timer);
      clearInterval(every);
      document.removeEventListener("visibilitychange", onVis);
    };
  }, [op, turn]);
  return { data, error, reload: () => setTurn((n) => n + 1) };
}

function Bars({ rows, bad = false, show = String }: { rows: { name: string; n: number }[]; bad?: boolean; show?: (n: number) => string }) {
  const top = Math.max(1, ...rows.map((r) => r.n));
  return (
    <ul class={`car-b${bad ? " bad" : ""}${show === String ? "" : " wide"}`}>
      {rows.map((r) => (
        <li key={r.name}>
          <span>{r.name}</span>
          <i><svg viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true"><rect class="car-fill" x="0" y="0" width={Math.max(2, Math.round((r.n / top) * 100))} height="8" /></svg></i>
          <span class="num">{show(r.n)}</span>
        </li>
      ))}
    </ul>
  );
}

const Fig = ({ label, value, sub }: { label: string; value: string; sub?: string }) => (
  <li>
    <small>{label}</small>
    <strong class="num">{value}</strong>
    {sub ? <small>{sub}</small> : null}
  </li>
);

const Note = ({ children }: { children: ComponentChildren }) => <div class="car-p"><p class="car-lead">{children}</p></div>;

type Day = { hours: { start: number; bytes: number }[]; used: { name: string; bytes: number }[]; total: number };

/** One bar an hour. Hover or read it out for the figure. */
function Hours({ d }: { d: Day }) {
  if (!d.hours.length) return null;
  const top = Math.max(1, ...d.hours.map((h) => h.bytes));
  const most = d.hours.reduce((a, h) => (h.bytes > a.bytes ? h : a), d.hours[0]);
  const mid = d.hours[Math.floor(d.hours.length / 2)];
  return (
    <div>
      <h3>Data each hour <span class="s">{bytes(d.total)}{most.bytes ? `, most at ${clock(most.start)}` : ""}</span></h3>
      <svg class="car-hours" viewBox="0 0 240 60" preserveAspectRatio="none" role="img" aria-label={`Data each hour: ${bytes(d.total)} in the last 24 hours`}>
        {d.hours.map((h, i) => {
          const high = h.bytes ? Math.max(1.5, (h.bytes / top) * 58) : 0.6;
          return <g key={h.start}><rect x={i * 10} y="0" width="10" height="60" class="hit"><title>{`${clock(h.start)}: ${bytes(h.bytes)}`}</title></rect><rect class="car-fill" x={i * 10 + 1} y={60 - high} width="8" height={high} /></g>;
        })}
      </svg>
      <p class="car-axis"><span>{clock(d.hours[0].start)}</span><span>{clock(mid.start)}</span><span>now</span></p>
      <details class="car-hours-list">
        <summary>Hour by hour</summary>
        <ul>
          {d.hours.map((h) => (
            <li key={h.start}><span>{clock(h.start)}</span><span class="num">{bytes(h.bytes)}</span></li>
          ))}
        </ul>
      </details>
    </div>
  );
}

function Network() {
  const rates = useSteadyRates();
  const { devices, loaded } = useDevices();
  const { services, loaded: svcLoaded } = useServices();
  const { network } = useNetwork();
  const { data: links } = useFeed<Links>("links.list");
  const { data: today } = useFeed<Day>("daily.network");
  const vpn = devices.filter((d: Device) => d.vpn?.enabled);
  const down = services.filter((s) => s.state.tone === "bad");
  // Only devices that send all their traffic through the VPN have an exit.
  const out = links ? links.devices.filter((d) => d.full && !links.exits[d.name]).length : 0;
  const exits = (links?.nodes ?? []).filter((n) => n.exit).map((n) => ({ name: n.name, who: links!.devices.filter((d) => links!.exits[d.name] === n.name).map((d) => d.name) }));
  const on = network?.vpn.peers_online ?? vpn.filter((d) => d.vpn?.online).length;
  const all = network?.vpn.peers_total ?? vpn.length;
  const dns = network?.dns;
  const lookups = dns?.service.running ? dns.blocking : null;
  const wait = "–";
  // Every box is there from the start, so nothing moves when its figure arrives.
  return (
    <div class="car-p car-net">
      <ul class="car-f six">
        <Fig label="Download" value={rates ? rate(rates.down) : wait} sub="30 s average" />
        <Fig label="Upload" value={rates ? rate(rates.up) : wait} sub="30 s average" />
        <Fig label="Devices online" value={network || loaded ? `${on} of ${all}` : wait} sub="over the VPN" />
        <Fig label="Services up" value={svcLoaded && services.length ? `${services.length - down.length} of ${services.length}` : wait} sub={down.length === 1 ? `down: ${down[0].name}` : down.length ? `${down.length} are down` : services.length ? "all answering" : "none watched"} />
        <Fig label="DNS lookups today" value={lookups ? lookups.queries_today.toLocaleString() : wait} sub={lookups ? `${lookups.blocked_pct_today}% blocked` : dns ? "DNS is not running" : ""} />
        <Fig label="VPN up for" value={network?.vpn.up_since ? ago(network.vpn.up_since).replace(" ago", "") : wait} sub={network ? network.vpn.state.label : ""} />
      </ul>
      <div class="car-2">
        <div>
          {today && <Hours d={today} />}
          {(exits.length > 0 || out > 0) && (
            <ul class="car-b two car-out">
              {exits.map((e) => <li key={e.name}><span>Out through {e.name}</span><span class="s">{e.who.length ? e.who.join(", ") : "nobody"}</span></li>)}
              {out > 0 && <li><span>Straight out</span><span class="s">{plural(out, "device", "devices")}</span></li>}
            </ul>
          )}
        </div>
        {today && today.used.length > 0 && (
          <div>
            <h3>Used the most in 24 hours</h3>
            <Bars rows={today.used.map((u) => ({ name: u.name, n: u.bytes }))} show={bytes} />
          </div>
        )}
      </div>
    </div>
  );
}

function more(n: number | null, a: string, b: string, same: string) {
  return n === null ? "" : n > 0 ? `${n}${a}` : n < 0 ? `${-n}${b}` : same;
}

function DailySlide({ d, error, refreshError }: { d: Daily | null; error: string; refreshError: string }) {
  if (!d) return <Note>{error || "Loading…"}</Note>;
  const n = d.news;
  if (!n) return (
    <div class="car-p">
      <p class="car-lead">Your first daily news is being written. Look again in a few minutes.</p>
      {refreshError && <small class="err inline">{refreshError}</small>}
      {d.ai_why && <small>{d.ai_why} <a href="/app/settings/integrations/ai">Set up AI</a></small>}
    </div>
  );
  const f = n.figures;
  const [lead, ...rest] = n.lines;
  return (
    <div class="car-p car-day">
      <div class="car-t">
        {lead && <p class="car-lead">{lead}</p>}
        {rest.map((l) => <p key={l}>{l}</p>)}
        {refreshError && <small class="err inline">{refreshError}</small>}
        {d.ai_why && <small>{d.ai_why} <a href="/app/settings/integrations/ai">Set up AI</a></small>}
      </div>
      <ul class="car-f">
        <Fig label="Data used" value={bytes(f.data)} sub={more(f.data_change, "% more than usual", "% less than usual", "about the usual")} />
        <Fig label="Addresses seen" value={String(f.addresses)} sub={`from ${plural(f.countries, "country", "countries")}`} />
        {f.banned !== null && <Fig label="Addresses banned" value={String(f.banned)} sub={more(f.banned_change, " more than before", " fewer than before", "same as before")} />}
        <Fig label="Updates installed" value={String(f.updates)} sub={f.updates ? `on ${plural(f.updates_servers, "server", "servers")}` : "nothing new"} />
      </ul>
      {(n.from.length > 0 || (f.banned !== null && n.banned_from.length > 0)) && (
        <div class="car-2">
          {n.from.length > 0 && <div><h3>Where your devices were</h3><Bars rows={n.from.map((r) => ({ name: r.name, n: r.count }))} /></div>}
          {f.banned !== null && n.banned_from.length > 0 && <div><h3>Where the banned ones are based</h3><Bars bad rows={n.banned_from.map((r) => ({ name: r.name, n: r.count }))} /></div>}
        </div>
      )}
    </div>
  );
}

function WorldSlide({ w, error }: { w: World | null; error: string }) {
  const msg = error || w?.error;
  if (msg) return <Note>{w?.error || "This could not be loaded just now."}</Note>;
  if (!w || !w.items.length) return <Note>{w && w.updated ? "There is no news to show right now." : "The world news is being fetched…"}</Note>;
  return (
    <div class="car-p">
      <ul class="car-news">
        {w.items.slice(0, 7).map((it, i) => {
          const body = (
            <>
              <strong>{it.title}</strong>
              {i === 0 && it.summary && <span>{it.summary}</span>}
              <small>{w.source}{it.at ? ` · ${clock(it.at)}` : ""}</small>
            </>
          );
          return <li key={it.url || it.title}>{it.url.startsWith("https://") ? <a href={it.url} target="_blank" rel="noopener noreferrer">{body}</a> : <div class="car-nolink">{body}</div>}</li>;
        })}
      </ul>
    </div>
  );
}

type Slide = { key: string; title: string; note: string; body: ComponentChildren };

export function Carousel({ servers, onPick }: { servers: Device[]; onPick: (id: string) => void }) {
  const daily = useFeed<Daily>("daily.latest", (r) => r.state === "writing", 2000, 90);
  const world = useFeed<World>("news.world", (r) => !r.updated && !r.error);
  const track = useRef<HTMLDivElement>(null);
  const [key, setKey] = useState(""); // none: the first slide, whichever that is once the servers have arrived
  const seen = useRef(key);
  const [asked, setAsked] = useState(false);
  const [refused, setRefused] = useState("");
  const writing = asked || daily.data?.state === "writing";
  const failed = refused || (daily.data?.state === "failed" ? daily.data.reason : "");

  useEffect(() => setAsked(false), [daily.data, daily.error]); // the answer after pressing has arrived

  const refreshNews = () => {
    setRefused("");
    setAsked(true);
    call("daily.refresh", {}, true).then(daily.reload, (e) => {
      setAsked(false);
      setRefused(e instanceof Error && e.message ? e.message : "The news could not be refreshed just now.");
    });
  };

  const slides: Slide[] = [
    ...(servers.length ? [{ key: "servers", title: "Your servers", note: "Taller is busier", body: <Servers3d servers={servers} onPick={onPick} /> }] : []),
    { key: "network", title: "Your VPN", note: "Right now", body: <Network /> },
    {
      key: "daily",
      title: "Your daily news",
      note: writing
        ? "Writing the news..."
        : daily.data?.news
          ? `${daily.data.news.source === "ai" ? "Written by AI, " : ""}${day(daily.data.news.at)} ${clock(daily.data.news.at)}`
          : "",
      body: <DailySlide d={daily.data} error={daily.error} refreshError={writing ? "" : failed} />,
    },
    { key: "world", title: "World news", note: world.data?.updated ? `${world.data.source}, updated ${clock(world.data.updated)}` : world.data?.source ?? "BBC News", body: <WorldSlide w={world.data} error={world.error} /> },
  ];
  const at = Math.max(0, slides.findIndex((s) => s.key === key));
  const here = slides[at];
  seen.current = here.key;

  const go = (i: number) => {
    const el = track.current;
    if (el) el.scrollTo({ left: ((i + slides.length) % slides.length) * el.clientWidth, behavior: reduced() ? "auto" : "smooth" });
  };

  useLayoutEffect(() => {
    const el = track.current;
    if (!el) return;
    const index = () => Math.max(0, slides.findIndex((s) => s.key === seen.current));
    const onScroll = () => {
      const s = slides[Math.min(slides.length - 1, Math.round(el.scrollLeft / el.clientWidth))];
      if (s && s.key !== seen.current) setKey(s.key);
    };
    // A resize or a slide appearing keeps the slide you are on.
    const keep = () => {
      const left = index() * el.clientWidth;
      if (Math.abs(el.scrollLeft - left) > 1) el.scrollTo({ left, behavior: "auto" });
    };
    el.addEventListener("scroll", onScroll, { passive: true });
    const size = new ResizeObserver(keep);
    size.observe(el);
    keep();
    return () => {
      el.removeEventListener("scroll", onScroll);
      size.disconnect();
    };
  }, [slides.length]);

  // On a phone the 3D scene is drawn small; zoom it to its own outline so it fills the width.
  useEffect(() => {
    const box = track.current?.querySelector<HTMLElement>(".scene");
    if (!box) return;
    const fit = () => {
      const svg = box.querySelector("svg");
      if (!svg || innerWidth >= 700) return;
      const b = svg.getBBox();
      if (!b.width || !b.height) return;
      const view = [b.x - 6, b.y - 6, b.width + 12, b.height + 12].join(" ");
      if (svg.getAttribute("viewBox") !== view || svg.hasAttribute("height")) {
        svg.setAttribute("viewBox", view);
        svg.removeAttribute("height");
      }
    };
    const watch = new MutationObserver(fit);
    watch.observe(box, { childList: true, subtree: true, attributes: true, attributeFilter: ["viewBox", "height"] });
    addEventListener("resize", fit);
    fit();
    return () => {
      watch.disconnect();
      removeEventListener("resize", fit);
    };
  }, [servers.length]);

  return (
    <section class="pn world car" aria-roledescription="carousel" aria-label="Highlights">
      <div class="pn-h">
        <h2 id="car-t">{here.title}</h2>
        {here.note && <span class="s" id="car-s">{here.note}</span>}
        {here.key === "daily" && (
          <button
            type="button"
            class="btn secondary car-refresh"
            aria-label="Refresh the news"
            title="Refresh the news"
            disabled={writing}
            onClick={refreshNews}
          >
            ↻
          </button>
        )}
        <span class="car-n">
          <button type="button" class="btn secondary" aria-label="Previous slide" onClick={() => go(at - 1)}>‹</button>
          <button type="button" class="btn secondary" aria-label="Next slide" onClick={() => go(at + 1)}>›</button>
        </span>
      </div>
      <div
        class="car-w"
        ref={track}
        tabIndex={0}
        aria-label="Slides. Use the left and right arrow keys to move between them."
        onKeyDown={(e) => {
          const d = ({ ArrowRight: 1, ArrowLeft: -1 } as Record<string, number>)[e.key];
          if (d && e.target === e.currentTarget) {
            e.preventDefault();
            go(at + d);
          }
        }}
      >
        {slides.map((s, i) => (
          <div class="car-i" key={s.key} role="group" aria-roledescription="slide" aria-label={s.title} inert={i !== at}>
            {s.body}
          </div>
        ))}
      </div>
      <div class="car-d" role="group" aria-label="Slides">
        {slides.map((s, i) => (
          <button type="button" key={s.key} aria-label={s.title} aria-current={i === at ? "true" : undefined} onClick={() => go(i)}>
            <span />
          </button>
        ))}
      </div>
    </section>
  );
}
