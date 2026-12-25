import { Fragment, type ComponentChildren } from "preact";
import { rate as speed } from "../../../src/format";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";
import { OverviewView } from "../../../src/views/overview";
import { usePhone } from "./phone";
import type { Device } from "../../../src/types";
import { useNetwork } from "../../../src/store";
import { vpnAnswer } from "../../../src/vpn-state";
import { useClientRate } from "../../../src/device-store";
import { deviceLabel } from "../../../src/device-groups";
import { AttentionList, sortForYou } from "../../attention";
import { useCards } from "../../cards";
import { goMachine, openPage } from "../../nav";
import { canFiles } from "../../panes/source";
import { canTerminal } from "../../panes/terminal";
import { aggregateDay, rankRibbons, useStreamData, brokenRibbon, ribbonTone, type StreamRibbon } from "../../../src/stream/data";
import { drawStream, fitCanvas, laneLayout, makeDrawRibbons, type DrawLayout, type DrawRibbon, type StreamColours } from "../../../src/stream/draw";
import "./stream.css";
import "./phone-home.css";
import { onSchemeChange } from "../../../src/scheme";

const historyMbit = (bytes: number) => (bytes ? speed(bytes / 3600) : "no data");

function LiveLane({
  ribbon,
  hour,
  liveRef,
  all,
}: {
  ribbon: StreamRibbon;
  hour: number;
  liveRef: { current: Record<string, number> };
  all: Device[];
}) {
  const rate = useClientRate(ribbon.device.vpn?.name ?? "");
  useEffect(() => {
    if (rate) liveRef.current[ribbon.device.id] = rate[0] + rate[1];
    else delete liveRef.current[ribbon.device.id];
  }, [rate?.[0], rate?.[1], ribbon.device.id]);

  let line = ribbon.device.state.label || "no data";
  if (hour === 24) {
    if (ribbon.problems.length) line = ribbon.problems[0].title;
    else if (rate && rate[0] + rate[1] > 0) line = `${speed(rate[0] + rate[1])} now`;
    else if (ribbon.history?.hasData) {
      line = ribbon.history.missing[23] || !ribbon.history.points[23] ? "No traffic" : `last hour: ${historyMbit(ribbon.history.points[23])}`;
    } else if (ribbon.history?.missing.every((value) => value)) {
      line = "no data";
    } else if (ribbon.device.vpn?.online) line = "connected";
  } else if (ribbon.history) {
    line = ribbon.history.missing[hour] ? "no data" : historyMbit(ribbon.history.points[hour]);
  }
  if (brokenRibbon(ribbon)) line = `Not answering · ${line}`;
  return <><b>{deviceLabel(ribbon.device, all)}</b><span>{line}</span></>;
}

function PhoneHomeTabs({ overview, setOverview }: { overview: boolean; setOverview: (open: boolean) => void }) {
  return (
    <div class="sm-home-tabs" role="group" aria-label="Home view">
      <button type="button" aria-pressed={!overview} class={overview ? "" : "on"} onClick={() => setOverview(false)}>Live traffic</button>
      <button type="button" aria-pressed={overview} class={overview ? "on" : ""} onClick={() => setOverview(true)}>Overview</button>
    </div>
  );
}

/** On a phone the Windows screen and the website's Home are side by side as two tabs; wider windows keep the Windows screen. */
export function Screen() {
  const phone = usePhone();
  const [overview, setOverview] = useState(false);
  if (phone && overview) {
    return (
      <div class="sm-overview-root">
        <PhoneHomeTabs overview setOverview={setOverview} />
        <div class="web dk-web sm-overview-web">
          <div class="main wide"><OverviewView /></div>
        </div>
      </div>
    );
  }
  return <LiveStream tabs={phone ? <PhoneHomeTabs overview={false} setOverview={setOverview} /> : null} />;
}

function LiveStream({ tabs }: { tabs: ComponentChildren }) {
  const data = useStreamData();
  const cards = useCards();
  const { network, error: networkError, cached: networkCached, timedOut: networkTimedOut } = useNetwork();
  const answer = vpnAnswer(network, networkError, "home", { cached: networkCached, timedOut: networkTimedOut, devices: data.devices, rates: data.rates });
  const canvas = useRef<HTMLCanvasElement>(null);
  const root = useRef<HTMLDivElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const drawMap = useRef(new Map<string, DrawRibbon>());
  const liveRef = useRef<Record<string, number>>({});
  const hourRef = useRef(24);
  const playingRef = useRef(false);
  const selectedRef = useRef("");
  const ribbonsRef = useRef<DrawRibbon[]>([]);
  const aggregateRef = useRef<{ sums: number[]; missing: boolean[]; labels: string[] }>({
    sums: Array<number>(24).fill(0), missing: Array<boolean>(24).fill(true), labels: [],
  });
  const moreRef = useRef(0);
  const layoutRef = useRef<DrawLayout | null>(null);
  const left = useRef<HTMLDivElement>(null);
  const lastHour = useRef(24);
  const coloursRef = useRef<StreamColours>({
    back: "", text: "", soft: "", line: "", lift: "", accent: "", onAccent: "",
    good: "", warn: "", bad: "", idle: "",
  });
  const [selectedId, setSelectedId] = useState("");
  const [hour, setHour] = useState(24);
  const [playing, setPlaying] = useState(false);
  const [context, setContext] = useState<{ device: Device; x: number; y: number } | null>(null);
  const reduced = useMemo(() => matchMedia("(prefers-reduced-motion: reduce)").matches, []);

  const ranked = useMemo(() => {
    return rankRibbons(data.ribbons).slice(0, 9);
  }, [data.ribbons]);
  moreRef.current = Math.max(0, data.ribbons.length - ranked.length);
  ribbonsRef.current = makeDrawRibbons(ranked, drawMap.current);

  const aggregate = useMemo(() => {
    return aggregateDay(data.ribbons);
  }, [data.ribbons]);
  aggregateRef.current = aggregate;
  const hasHistory = aggregate.sums.some((value, index) => value > 0 || !aggregate.missing[index]);

  selectedRef.current = selectedId;
  const selected = ranked.find((item) => item.device.id === selectedId) ?? null;
  const problems = sortForYou(data.attention);
  const chosenIndex = hour === 24 ? 23 : hour;
  const liveTitle = hour === 24 ? (data.rates ? speed(data.rates.down + data.rates.up) : "Now")
    : (aggregate.labels[chosenIndex] || `${String(chosenIndex).padStart(2, "0")}:00`);
  const detail = hour === 24 ? (data.rates ? "Live total through the VPN" : "Waiting for live numbers") : aggregate.missing[chosenIndex] ? "No traffic measured in this hour" : `${historyMbit(aggregate.sums[chosenIndex])} on average in this hour`;
  const events = data.timeline?.events.slice(0, 1) ?? [];

  useEffect(() => {
    const rootElement = root.current;
    if (!rootElement) return;
    const readColours = () => {
      const css = getComputedStyle(document.documentElement);
      const value = (name: string) => css.getPropertyValue(name).trim();
      coloursRef.current = {
        back: value("--back"), text: value("--text"), soft: value("--soft"), line: value("--line"),
        lift: value("--lift"), accent: value("--accent"), onAccent: value("--on-accent"),
        good: value("--good"), warn: value("--warn"), bad: value("--bad"), idle: value("--idle"),
      };
    };
    readColours();
    const stopScheme = onSchemeChange(readColours);
    const observer = new ResizeObserver(place);
    observer.observe(rootElement);
    const narrow = window.matchMedia("(max-width: 600px)");
    narrow.addEventListener("change", place);
    return () => {
      observer.disconnect();
      narrow.removeEventListener("change", place);
      stopScheme();
    };
  }, []);

  // One layout for the names (HTML) and the ribbons (canvas). The left column's free strip carries the band.
  function place() {
    const box = root.current, column = left.current;
    if (!box || !column) return;
    const lanes = box.querySelectorAll<HTMLButtonElement>(".sm-lane");
    if (window.matchMedia("(max-width: 600px)").matches) {
      lanes.forEach((lane) => {
        lane.style.top = "";
        lane.style.left = "";
      });
      layoutRef.current = null;
      return;
    }
    const w = Math.max(1, box.clientWidth), h = Math.max(1, box.clientHeight);
    const links = column.lastElementChild as HTMLElement;
    const above = links.previousElementSibling as HTMLElement;
    const free: [number, number] = [column.offsetTop + above.offsetTop + above.offsetHeight + 12, column.offsetTop + links.offsetTop - 12];
    const layout = laneLayout(w, h, lanes.length, free);
    layoutRef.current = layout;
    lanes.forEach((lane, index) => {
      lane.style.top = `${layout.laneYs[index] - 19}px`;
      lane.style.left = `${layout.rightX}px`;
    });
  }
  useLayoutEffect(place);

  useEffect(() => {
    if (reduced) return;
    let frame = 0;
    let previous = performance.now();
    const tick = (now: number) => {
      if (!document.hidden) {
        if (playingRef.current) {
          const delta = Math.min(100, now - previous);
          hourRef.current = Math.min(24, hourRef.current + delta / 1250);
          const whole = hourRef.current >= 24 ? 24 : Math.floor(hourRef.current);
          if (whole !== lastHour.current) setHour((lastHour.current = whole));
          if (hourRef.current >= 24) {
            playingRef.current = false;
            setPlaying(false);
          }
        }
        const step = Math.min(0.1, (now - previous) / 1000);
        previous = now;
        const canvasElement = canvas.current;
        const layout = layoutRef.current;
        if (canvasElement && layout) {
          const ctx = fitCanvas(canvasElement, layout.w, layout.h);
          if (ctx) {
            drawStream(ctx, layout, ribbonsRef.current, hourRef.current, now / 1000, step, false,
              selectedRef.current, aggregateRef.current.sums, aggregateRef.current.missing,
              coloursRef.current, liveRef.current, aggregateRef.current.labels, moreRef.current);
          }
        }
      }
      frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [reduced]);

  useEffect(() => {
    if (!reduced) return;
    const canvasElement = canvas.current;
    const layout = layoutRef.current;
    if (!canvasElement || !layout) return;
    const ctx = fitCanvas(canvasElement, layout.w, layout.h);
    if (ctx) drawStream(ctx, layout,
      ribbonsRef.current, hour, 0, 0, true, selectedId, aggregate.sums, aggregate.missing,
      coloursRef.current, liveRef.current, aggregate.labels, moreRef.current);
  }, [reduced, ranked, hour, selectedId, aggregate]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !document.querySelector("main.dk-main[hidden]")) {
        setSelectedId("");
        setContext(null);
      }
    };
    const onOutside = (event: MouseEvent) => {
      if (context && menuRef.current && !menuRef.current.contains(event.target as Node)) setContext(null);
    };
    addEventListener("keydown", onKey);
    addEventListener("mousedown", onOutside);
    return () => {
      removeEventListener("keydown", onKey);
      removeEventListener("mousedown", onOutside);
    };
  }, [context]);

  useEffect(() => {
    if (context) {
      const menu = menuRef.current;
      if (menu) {
        if (window.matchMedia("(max-width: 600px)").matches) {
          menu.style.left = "";
          menu.style.top = "";
        } else {
          const rect = root.current?.getBoundingClientRect();
          const maxX = (rect?.width ?? 900) - 180;
          const maxY = (rect?.height ?? 600) - 140;
          menu.style.left = `${Math.max(8, Math.min(maxX, context.x - (rect?.left ?? 0)))}px`;
          menu.style.top = `${Math.max(8, Math.min(maxY, context.y - (rect?.top ?? 0)))}px`;
        }
      }
      menuRef.current?.querySelector<HTMLButtonElement>("button")?.focus();
    }
  }, [context]);

  function laneKey(event: KeyboardEvent, index: number) {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    event.preventDefault();
    const buttons = root.current?.querySelectorAll<HTMLButtonElement>(".sm-lane");
    const next = (index + (event.key === "ArrowDown" ? 1 : -1) + (buttons?.length ?? 1)) % (buttons?.length ?? 1);
    buttons?.[next]?.focus();
  }

  function pickLane(deviceId: string) {
    const next = selectedId === deviceId ? "" : deviceId;
    setSelectedId(next);
    if (next && window.matchMedia("(max-width: 600px)").matches) {
      requestAnimationFrame(() => root.current?.querySelector<HTMLElement>(".sm-details")?.scrollIntoView({ block: "nearest" }));
    }
  }

  const cardLinks = [
    [cards[0]?.key, cards[0]?.title, "/devices"], [cards[1]?.key, cards[1]?.title, "/apps"],
    [cards[2]?.key, cards[2]?.title, "/network"], [cards[3]?.key, cards[3]?.title, "/settings/certificate"],
  ] as [string | undefined, string | undefined, string][];

  return (
    <div class="sm-root" ref={root}>
      {tabs}
      <canvas ref={canvas} class="sm-canvas" aria-hidden="true" />
      <div class="sm-left" ref={left}>
        <div class="sm-vpn">
          <button type="button" class="sm-vpn-state" onClick={() => openPage("/network")}>
            {answer.title && <strong class={answer.tone}>{answer.title}</strong>}
            {answer.devices && <span>{answer.devices}</span>}
            {(answer.asOf || answer.detail) && <small>{[answer.asOf, answer.detail].filter(Boolean).join(" · ")}</small>}
          </button>
          {data.devicesLoaded && !data.devices.length && (
            <button type="button" class="dk-btn primary" onClick={() => openPage("/add")}>Add a device</button>
          )}
        </div>
        <div class="sm-clock" aria-live="polite"><b>{liveTitle}</b><span>{detail}</span></div>
        {problems.length > 0 && !selected && (
          <section class="sm-needs" aria-label="Things need you">
            <button type="button" class="sm-needs-title" onClick={() => openPage("/needs")}>
              {problems.length} {problems.length === 1 ? "thing needs" : "things need"} you <u>Show all</u>
            </button>
            <AttentionList items={problems.slice(0, 3)} />
          </section>
        )}
        {selected && (
          <div class="sm-details" aria-live="polite">
            <b>{selected.device.name}</b><span>{selected.device.state.label}</span>
            <div class="sm-actions">
              {selected.problems.length > 0 && (
                <button type="button" class="sm-primary" onClick={() => openPage(`/needs/${encodeURIComponent(sortForYou(selected.problems)[0].id)}`)}>
                  See the problem
                </button>
              )}
              <button type="button" class={selected.problems.length ? "" : "sm-primary"} onClick={() => goMachine(selected.device.id)}>Open</button>
              {canFiles(selected.device) && <button type="button" onClick={() => goMachine(selected.device.id, "files")}>Files</button>}
              {canTerminal(selected.device) && <button type="button" onClick={() => goMachine(selected.device.id, "terminal")}>Terminal</button>}
            </div>
          </div>
        )}
        <div class="sm-links">
          {hasHistory && (
            <button
              type="button"
              class="sm-play"
              disabled={reduced}
              onClick={() => {
                const next = !playing;
                playingRef.current = next;
                setPlaying(next);
                if (next && hourRef.current >= 24) {
                  hourRef.current = lastHour.current = 0;
                  setHour(0);
                }
              }}
            >
              {playing ? "Stop" : "Play the day"}
            </button>
          )}
          <div class="sm-cards" aria-label="Everything else">
            {cardLinks.filter(([, title]) => title).map(([key, title, target], i) => (
              <Fragment key={key}>
                {i > 0 && <span class="sm-sep" aria-hidden="true">·</span>}
                <button type="button" onClick={() => openPage(target)}>{title}</button>
              </Fragment>
            ))}
          </div>
          {events.length > 0 && (
            <div class="sm-events" aria-label="Latest events">
              {events.map((event) => (
                <button type="button" key={event.id} onClick={() => openPage("/activity")}>Latest: {event.label}</button>
              ))}
            </div>
          )}
        </div>
      </div>
      <div class="sm-lanes" aria-label="Devices">
        {ranked.map((ribbon, index) => (
          <button
            type="button"
            class={`sm-lane sm-tone-${ribbonTone(ribbon)}${selectedId === ribbon.device.id ? " sm-selected" : ""}`}
            key={ribbon.device.id}
            onClick={() => pickLane(ribbon.device.id)}
            onContextMenu={(event) => {
              event.preventDefault();
              setContext({ device: ribbon.device, x: event.clientX, y: event.clientY });
            }}
            onKeyDown={(event) => laneKey(event, index)}
            aria-pressed={selectedId === ribbon.device.id}
          >
            <LiveLane ribbon={ribbon} hour={hour} liveRef={liveRef} all={data.devices} />
          </button>
        ))}
        {moreRef.current > 0 && (
          <button type="button" class="sm-lane sm-more" onClick={() => openPage("/devices")}>
            <b>and {moreRef.current} more</b><span>Open devices</span>
          </button>
        )}
      </div>
      {context && (
        <div
          ref={menuRef}
          class="sm-menu"
          role="menu"
          aria-label={`Actions for ${context.device.name}`}
        >
          <button type="button" role="menuitem" onClick={() => (goMachine(context.device.id), setContext(null))}>Open</button>
          {canFiles(context.device) && <button type="button" role="menuitem" onClick={() => (goMachine(context.device.id, "files"), setContext(null))}>Files</button>}
          {canTerminal(context.device) && <button type="button" role="menuitem" onClick={() => (goMachine(context.device.id, "terminal"), setContext(null))}>Terminal</button>}
        </div>
      )}
      {hasHistory && (playing || hour < 24) && (
        <div class="sm-scrub">
          <span class="sm-scrub-label">{hour < 24 ? liveTitle : "Now"}</span>
          <input
            class="sm-time"
            type="range"
            min="0"
            max="24"
            step="1"
            value={hour}
            aria-label="Chosen hour"
            onInput={(event) => {
              const next = Number(event.currentTarget.value);
              playingRef.current = false;
              setPlaying(false);
              hourRef.current = lastHour.current = next;
              setHour(next);
            }}
          />
          <span class="sm-scrub-label">Now</span>
        </div>
      )}
      {(data.devicesError || data.historyError || data.attentionError || data.timelineError) && (
        <p class="sm-error" role="alert">Some live information is unavailable.</p>
      )}
    </div>
  );
}
