import { rate as speed } from "../../format";
// Stream, at the top of Home: live VPN traffic to every device, and the last 24 hours again.
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";
import { useClientRate } from "../../device-store";
import { deviceLabel } from "../../device-groups";
import { aggregateDay, brokenRibbon, rankRibbons, ribbonTone, useStreamData, type StreamRibbon } from "../../stream/data";
import { drawStream, fitCanvas, laneLayout, makeDrawRibbons, type DrawLayout, type DrawRibbon, type StreamColours } from "../../stream/draw";
import "./stream.css";
import { onSchemeChange } from "../../scheme";

function Lane({ ribbon, hour, live, all }: { ribbon: StreamRibbon; hour: number; live: Record<string, number>; all: StreamRibbon["device"][] }) {
  const { device, history, problems } = ribbon;
  const pair = useClientRate(device.vpn?.name ?? "");
  const rate = pair ? pair[0] + pair[1] : null;
  useEffect(() => {
    if (rate === null) delete live[device.id];
    else live[device.id] = rate;
  }, [rate, device.id]);
  const past = (index: number) => (!history || history.missing[index] ? "no data" : speed(history.points[index] / 3600));
  let line = device.state.label || "no data";
  if (hour < 24) line = history ? past(hour) : line;
  else if (problems.length) line = problems[0].title;
  else if (rate) line = `${speed(rate)} now`;
  else if (history?.hasData) line = history.missing[23] || !history.points[23] ? "No traffic" : `last hour: ${past(23)}`;
  return <><b>{deviceLabel(device, all)}</b><span>{brokenRibbon(ribbon) ? `Not answering · ${line}` : line}</span></>;
}

/** The colours as the canvas can use them: a variable with light-dark() only resolves on a real element. */
function readColours(box: HTMLElement): StreamColours {
  const probe = box.appendChild(document.createElement("i"));
  const colour = (name: string) => {
    probe.style.color = `var(${name})`;
    return getComputedStyle(probe).color;
  };
  const found = {
    back: colour("--bg"), text: colour("--ink"), soft: colour("--soft"), line: colour("--line"), lift: colour("--hover"),
    accent: colour("--accent"), onAccent: colour("--accent-ink"), good: colour("--ok"), warn: colour("--warn"),
    bad: colour("--bad"), idle: colour("--idle"),
  };
  probe.remove();
  return found;
}

export function StreamHero({ needs }: { needs: number }) {
  const data = useStreamData();
  const box = useRef<HTMLDivElement>(null);
  const head = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const reduced = useMemo(() => matchMedia("(prefers-reduced-motion: reduce)").matches, []);
  const [narrow, setNarrow] = useState(() => matchMedia("(max-width: 700px)").matches);
  const [hour, setHour] = useState(24);
  const [playing, setPlaying] = useState(false);
  const shown = useMemo(() => rankRibbons(data.ribbons).slice(0, narrow ? 6 : 8), [data.ribbons, narrow]);
  const more = data.ribbons.length - shown.length;
  const day = useMemo(() => aggregateDay(data.ribbons), [data.ribbons]);
  const hasDay = day.sums.some((bytes) => bytes > 0);
  // Everything the drawing loop reads; it runs once per visit and never sees old state.
  const now = useRef({
    known: new Map<string, DrawRibbon>(), ribbons: [] as DrawRibbon[], live: {} as Record<string, number>, layout: null as DrawLayout | null,
    colours: null as StreamColours | null, hour: 24, whole: 24, playing: false, picked: "", day, more: 0, narrow,
  }).current;
  now.ribbons = makeDrawRibbons(shown, now.known);
  now.day = day;
  now.more = more;
  now.narrow = narrow;
  useEffect(() => {
    // The drawing's memory of a device goes when the device does.
    const there = new Set(data.devices.map((device) => device.id));
    for (const id of now.known.keys()) if (!there.has(id)) now.known.delete(id);
  }, [data.devices]);

  function draw(time: number, step: number) {
    if (!canvas.current || !now.layout || !now.colours) return;
    const ctx = fitCanvas(canvas.current, now.layout.w, now.layout.h);
    if (ctx) drawStream(ctx, now.layout, now.ribbons, now.hour, time / 1000, step, reduced, now.picked, now.day.sums, now.day.missing, now.colours, now.live, now.day.labels, now.more);
  }

  function place() {
    const b = box.current;
    if (!b) return;
    const lanes = [...b.querySelectorAll<HTMLElement>(".sw-lane")];
    const above = now.narrow || !head.current ? undefined : ([head.current.offsetHeight + 16, b.clientHeight - 116] as [number, number]);
    const layout = laneLayout(b.clientWidth, b.clientHeight, lanes.length, above, now.narrow);
    now.layout = layout;
    // Read all lane heights before writing styles to avoid forced synchronous reflow per lane.
    const heights = lanes.map((lane) => lane.offsetHeight);
    lanes.forEach((lane, index) => {
      lane.style.top = `${layout.laneYs[index] - heights[index] / 2}px`;
      lane.style.left = `${layout.rightX}px`;
    });
    if (reduced) draw(0, 0);
  }
  useLayoutEffect(place, [shown.length, more, narrow]);

  useEffect(() => {
    const b = box.current!;
    now.colours = readColours(b);
    const stopScheme = onSchemeChange(() => {
      now.colours = readColours(b);
      if (reduced) draw(0, 0);
    });
    if (reduced) draw(0, 0);
    const small = matchMedia("(max-width: 700px)");
    const resized = () => setNarrow(small.matches);
    small.addEventListener("change", resized);
    const watch = new ResizeObserver(place);
    watch.observe(b);
    let onScreen = true;
    const seen = new IntersectionObserver(([entry]) => (onScreen = entry.isIntersecting));
    seen.observe(b);
    let frame = 0, last = performance.now();
    const tick = (time: number) => {
      frame = requestAnimationFrame(tick);
      const gap = time - last;
      if (now.narrow && gap < 30) return; // half the frames on a phone, for its battery
      last = time;
      if (document.hidden || (!onScreen && !now.playing)) return;
      if (now.playing) {
        now.hour = Math.min(24, now.hour + Math.min(100, gap) / 1250);
        const whole = Math.floor(now.hour);
        if (whole !== now.whole) setHour((now.whole = whole));
        if (whole === 24) setPlaying((now.playing = false));
      }
      draw(time, Math.min(0.1, gap / 1000));
    };
    if (!reduced) frame = requestAnimationFrame(tick);
    return () => {
      cancelAnimationFrame(frame);
      small.removeEventListener("change", resized);
      watch.disconnect();
      seen.disconnect();
      stopScheme();
    };
  }, []);

  function goTo(next: number) {
    now.hour = now.whole = next;
    setHour(next);
  }

  const { rates } = data;
  const title = hour < 24 ? day.labels[hour] : rates ? speed(rates.down + rates.up) : "Now";
  const detail = hour < 24
    ? day.missing[hour] ? "No traffic measured in this hour" : `${speed(day.sums[hour] / 3600)} on average in this hour`
    : rates ? "Live total through the VPN" : "Waiting for live numbers";
  const pick = (id: string) => () => (now.picked = id, reduced && draw(0, 0));

  return (
    <section class="sw" aria-label="Live traffic">
      <div class="sw-head" ref={head}>
        <strong>{title}</strong>
        <span>{detail}</span>
        <p>
          {needs > 0 ? <a href="#needs" onClick={(e) => (e.preventDefault(), document.querySelector(".home .first, .home .needs-pn")?.scrollIntoView({ behavior: reduced ? "auto" : "smooth" }))}>{needs} {needs === 1 ? "thing needs" : "things need"} you</a> : null}
          {hasDay && !reduced && (
            <button type="button" class="btn secondary" onClick={() => {
              now.playing = !playing;
              setPlaying(!playing);
              if (!playing && now.hour >= 24) goTo(0);
            }}>
              {playing ? "Stop" : "Play the day"}
            </button>
          )}
        </p>
      </div>
      <div class="sw-box" ref={box}>
        <canvas ref={canvas} aria-hidden="true" />
        {shown.map((ribbon) => (
          <a key={ribbon.device.id} class={`sw-lane ${ribbonTone(ribbon)}`} href={`/app/devices/${encodeURIComponent(ribbon.device.id)}`}
            onPointerEnter={pick(ribbon.device.id)} onPointerLeave={pick("")} onFocus={pick(ribbon.device.id)} onBlur={pick("")}>
            <Lane ribbon={ribbon} hour={hour} live={now.live} all={data.devices} />
          </a>
        ))}
        {more > 0 && <a class="sw-lane" href="/app/devices"><b>and {more} more</b><span>All devices</span></a>}
      </div>
      {hasDay && (playing || hour < 24) && (
        <div class="sw-scrub">
          <span class="sw-scrub-label">{hour < 24 ? day.labels[hour] : "Now"}</span>
          <input type="range" min="0" max="24" step="1" value={hour} aria-label="Hour of the last day" aria-valuetext={hour < 24 ? day.labels[hour] : "Now"}
            onInput={(e) => {
              setPlaying((now.playing = false));
              goTo(Number(e.currentTarget.value));
            }} />
          <span class="sw-scrub-label">Now</span>
        </div>
      )}
      {(data.devicesError || data.historyError) && <p class="error" role="alert">Some of the traffic could not be read.</p>}
    </section>
  );
}
