// The home map in the app: the picture on top, every device in one table, the chosen one's details on the right.
import { Globe } from "lucide-preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { call, read } from "../../../src/api";
import { ago, rate } from "../../../src/format";
import { ask } from "../../../src/modal";
import { Scene } from "../../../src/scene";
import { onStream, useDevices, useRates, useTick } from "../../../src/store";
import type { BgJob } from "../../../src/types";
import { goMachine } from "../../nav";
import { useDevicesHead } from "../../../src/views/devices-tabs";
import { PageHead } from "../../../src/page-head";
import { errText } from "../../pieces";
import { awayKey, floorsFor, type Act, type HomeMap, type Net, type Node } from "./data";
import { Detail } from "./detail";
import { ActStatus } from "./parts";
import { MapTable } from "./table";
import { usePhone } from "../stream/phone";
import "./homemap.css";

function useAct(reload: () => Promise<void>): Act {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  async function run<T>(fn: () => Promise<T>, done?: (r: T) => string): Promise<T | undefined> {
    setBusy(true);
    setError("");
    setNote("");
    try {
      const r = await fn();
      await reload();
      setNote(done ? done(r) : "Saved.");
      return r;
    } catch (e) {
      setError(errText(e));
      return undefined;
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, note, run, clear: () => (setError(""), setNote("")) };
}

export function Screen() {
  const [d, setD] = useState<HomeMap | null>(null);
  const [error, setError] = useState("");
  const [sel, setSel] = useState("");
  const [mapOpen, setMapOpen] = useState(false);
  const [jobs, setJobs] = useState<Record<string, BgJob>>({});
  const live = useRef(true);
  const mapBox = useRef<HTMLDivElement>(null);
  const view = useRef({ zoom: 1, x: 0, y: 0 });
  const pointers = useRef(new Map<number, { x: number; y: number }>());
  const pan = useRef<{ id: number; x: number; y: number; baseX: number; baseY: number; moved: boolean } | null>(null);
  const pinch = useRef<{ a: number; b: number; dist: number; zoom: number; x: number; y: number; originX: number; originY: number; contentX: number; contentY: number } | null>(null);
  const drag = useRef({ moved: false, suppress: false });
  const rates = useRates();
  const { devices } = useDevices();
  const phone = usePhone();
  useTick(30);
  const head = useDevicesHead("map");

  const isPhone = () => window.matchMedia("(max-width: 600px)").matches;

  function applyMap() {
    const box = mapBox.current;
    const scene = box?.querySelector<HTMLElement>(".scene");
    if (!scene) return;
    const v = view.current;
    if (!isPhone()) {
      v.zoom = 1;
      v.x = 0;
      v.y = 0;
      scene.style.transform = "";
      return;
    }
    const vw = scene.offsetWidth, vh = scene.offsetHeight;
    const sw = vw * v.zoom, sh = vh * v.zoom;
    v.x = sw <= vw ? 0 : Math.min(0, Math.max(vw - sw, v.x));
    v.y = sh <= vh ? 0 : Math.min(0, Math.max(vh - sh, v.y));
    scene.style.transform = `translate(${v.x}px, ${v.y}px) scale(${v.zoom})`;
  }

  function zoomMap(factor: number) {
    if (!isPhone()) return;
    const scene = mapBox.current?.querySelector<HTMLElement>(".scene");
    if (!scene) return;
    const v = view.current;
    const cx = scene.offsetWidth / 2, cy = scene.offsetHeight / 2;
    const next = Math.min(4, Math.max(1, v.zoom * factor));
    const k = next / v.zoom;
    v.x = cx - (cx - v.x) * k;
    v.y = cy - (cy - v.y) * k;
    v.zoom = next;
    applyMap();
  }

  function resetMap() {
    view.current = { zoom: 1, x: 0, y: 0 };
    applyMap();
  }

  function pointDown(e: PointerEvent) {
    if (!isPhone() || (e.pointerType === "mouse" && e.button !== 0)) return;
    if ((e.target as Element | null)?.closest?.("button")) return;
    drag.current.suppress = false;
    pointers.current.set(e.pointerId, { x: e.clientX, y: e.clientY });
    if (pointers.current.size === 1) {
      pan.current = { id: e.pointerId, x: e.clientX, y: e.clientY, baseX: view.current.x, baseY: view.current.y, moved: false };
      pinch.current = null;
      drag.current.moved = false;
    } else if (pointers.current.size === 2) {
      const [a, b] = [...pointers.current.entries()];
      const scene = mapBox.current?.querySelector<HTMLElement>(".scene");
      const rect = scene?.getBoundingClientRect();
      const v = view.current;
      const originX = (rect?.left ?? 0) - v.x, originY = (rect?.top ?? 0) - v.y;
      const midX = (a[1].x + b[1].x) / 2, midY = (a[1].y + b[1].y) / 2;
      pan.current = null;
      drag.current.moved = true;
      pinch.current = {
        a: a[0], b: b[0],
        dist: Math.max(1, Math.hypot(a[1].x - b[1].x, a[1].y - b[1].y)),
        zoom: v.zoom, x: v.x, y: v.y, originX, originY,
        contentX: (midX - originX - v.x) / v.zoom,
        contentY: (midY - originY - v.y) / v.zoom,
      };
      const target = e.currentTarget as HTMLElement;
      for (const id of pointers.current.keys()) target.setPointerCapture?.(id);
    }
  }

  function pointMove(e: PointerEvent) {
    const map = pointers.current;
    if (!map.has(e.pointerId)) return;
    map.set(e.pointerId, { x: e.clientX, y: e.clientY });
    if (pinch.current && map.size >= 2) {
      const a = map.get(pinch.current.a), b = map.get(pinch.current.b);
      if (!a || !b) return;
      e.preventDefault();
      const p = pinch.current, v = view.current;
      const dist = Math.max(1, Math.hypot(a.x - b.x, a.y - b.y));
      const midX = (a.x + b.x) / 2, midY = (a.y + b.y) / 2;
      const next = Math.min(4, Math.max(1, p.zoom * (dist / p.dist)));
      v.zoom = next;
      v.x = midX - p.originX - p.contentX * next;
      v.y = midY - p.originY - p.contentY * next;
      applyMap();
      return;
    }
    if (pan.current && pan.current.id === e.pointerId) {
      const dx = e.clientX - pan.current.x, dy = e.clientY - pan.current.y;
      if (!pan.current.moved && Math.hypot(dx, dy) > 8) {
        pan.current.moved = true;
        drag.current.moved = true;
        (e.currentTarget as HTMLElement).setPointerCapture?.(e.pointerId);
      }
      if (pan.current.moved) {
        e.preventDefault();
        view.current.x = pan.current.baseX + dx;
        view.current.y = pan.current.baseY + dy;
        applyMap();
      }
    }
  }

  function pointEnd(e: PointerEvent) {
    const map = pointers.current;
    if (!map.has(e.pointerId)) return;
    map.delete(e.pointerId);
    if (map.size < 2) pinch.current = null;
    if (map.size === 1) {
      const [id, pos] = [...map.entries()][0];
      pan.current = { id, x: pos.x, y: pos.y, baseX: view.current.x, baseY: view.current.y, moved: true };
    } else if (!map.size) {
      pan.current = null;
      if (drag.current.moved) drag.current.suppress = true;
      drag.current.moved = false;
    }
  }

  function mapClick(e: MouseEvent) {
    if (!isPhone() || !drag.current.suppress) return;
    drag.current.suppress = false;
    e.stopPropagation();
    e.preventDefault();
  }

  const load = async () => {
    try {
      const r = await read<HomeMap>("home.map");
      if (live.current) {
        setD(r);
        setError("");
      }
    } catch (e) {
      if (live.current) setError(errText(e));
    }
  };
  const act = useAct(load);

  useEffect(() => {
    live.current = true;
    void load();
    const every = setInterval(() => document.visibilityState === "visible" && void load(), 20000);
    const off = onStream("job", (raw) => {
      const j = raw as BgJob;
      if (j.kind !== "home-look" && !j.kind?.startsWith("wake:")) return;
      setJobs((all) => ({ ...all, [j.kind]: j }));
      if (j.state !== "running") void load();
    });
    return () => {
      live.current = false;
      clearInterval(every);
      off();
    };
  }, []);

  useEffect(() => {
    const box = mapBox.current;
    if (!box) return;
    const apply = () => applyMap();
    const seen = new ResizeObserver(apply);
    seen.observe(box);
    const narrow = window.matchMedia("(max-width: 600px)");
    narrow.addEventListener("change", apply);
    addEventListener("resize", apply);
    apply();
    return () => {
      seen.disconnect();
      narrow.removeEventListener("change", apply);
      removeEventListener("resize", apply);
    };
  }, [d, mapOpen, phone]);

  const nets = d?.nets ?? [];
  const away = d?.away ?? [];
  const looking = jobs["home-look"] ? jobs["home-look"].state === "running" : !!d?.looking;
  const fresh = nets.flatMap((x) => x.nodes).filter((n) => !n.known).length;
  const looked = Math.max(0, ...nets.map((n) => n.looked));
  const at = nets.flatMap((net) => net.nodes.map((n) => ({ n, net }))).find((x) => x.n.id === sel) ?? null;
  const awayAt = away.find((a) => awayKey(a.id) === sel) ?? null;

  const look = () => void act.run(() => call("home.look"), () => "");
  const wake = (n: Node) => void act.run(() => call("home.wake", { id: n.id }), () => "");
  const setNet = (net: Net, enabled: boolean) =>
    void act.run(() => call<{ message: string }>("home.set_net", { id: net.id, enabled }), (r) => r.message);
  const save = async (n: Node, label: string, type: string) => {
    const r = await act.run(() => call("home.save_device", { id: n.id, label, type }), () => "Saved.");
    if (r) setSel("");
  };
  const forget = async (n: Node) => {
    const ok = await ask<boolean>(`Forget ${n.name}?`, (close) => (
      <div class="dk-form">
        <p>It is taken off the map. If it comes back, it counts as new and you hear about it.</p>
        <div class="dk-actions">
          <button type="button" class="dk-btn" onClick={() => close(false)}>Cancel</button>
          <button type="button" class="dk-btn danger" onClick={() => close(true)}>Forget</button>
        </div>
      </div>
    ));
    if (!ok) return;
    const r = await act.run(() => call("home.forget_device", { id: n.id }), () => "Forgotten.");
    if (r) setSel("");
  };
  const pick = (id: string) => {
    setSel(id);
    if (isPhone()) return;
    requestAnimationFrame(() => {
      const row = [...document.querySelectorAll<HTMLElement>("[data-mprow]")].find((el) => el.dataset.mprow === id);
      row?.scrollIntoView({ block: "nearest" });
    });
  };

  return (
    <div>
      <PageHead
        {...head}
        actions={nets.some((n) => n.enabled) && (
          <button type="button" class="dk-btn" disabled={looking || act.busy} onClick={look}>
            {looking ? "Looking…" : "Look now"}
          </button>
        )}
      />
      <div class="dk-page mp-screen">
      <div class="mp-sum">
        {fresh > 0 && <span class="mp-new-count">{fresh} new</span>}
        {looked > 0 && <span>Looked {ago(looked)}</span>}
        <span class="mp-rates">
          <Globe size={14} aria-hidden="true" />
          {rates ? `VPN traffic now: ${rate(rates.down)} down, ${rate(rates.up)} up` : "Your network and the VPN meet here"}
        </span>
      </div>
      {phone && d && (nets.some((n) => n.nodes.length) || away.length > 0) && (
        <button
          type="button"
          class="dk-btn mp-map-toggle"
          aria-expanded={mapOpen}
          aria-controls="home-map-picture"
          onClick={() => {
            setMapOpen((open) => !open);
            if (mapOpen) resetMap();
          }}
        >
          {mapOpen ? "Hide picture" : "Show picture"}
        </button>
      )}
      {error && (
        <p class="dk-err" role="alert">
          {error} <button type="button" class="dk-link" onClick={() => void load()}>Try again</button>
        </p>
      )}
      {(act.error || act.note) && <ActStatus act={act} />}
      {looking && <p class="mp-muted" role="status">Looking at your home network…</p>}
      {!d && !error && <p class="dk-muted" role="status">Drawing the map…</p>}
      {d && (nets.some((n) => n.nodes.length) || away.length > 0) && (!phone || mapOpen) && (
        <div
          id="home-map-picture"
          ref={mapBox}
          class="web dk-scene pn dk-floor mp-scene"
          onPointerDown={pointDown}
          onPointerMove={pointMove}
          onPointerUp={pointEnd}
          onPointerCancel={pointEnd}
          onLostPointerCapture={pointEnd}
          onClickCapture={mapClick}
          onContextMenu={(event) => {
            if (isPhone()) event.preventDefault();
          }}
        >
          <Scene floors={floorsFor(d, devices)} listed label="Your home network and the VPN" onPick={pick} />
          {phone && (
            <>
              <div class="mp-maptools" role="group" aria-label="Map controls">
                <button type="button" class="dk-btn" onClick={() => zoomMap(1 / 1.5)} aria-label="Zoom out">−</button>
                <button type="button" class="dk-btn" onClick={() => zoomMap(1.5)} aria-label="Zoom in">+</button>
                <button type="button" class="dk-btn" onClick={resetMap}>Reset map</button>
              </div>
              <p class="mp-maphint">Drag to move, pinch to zoom, or tap a block.</p>
            </>
          )}
        </div>
      )}
      {d && !nets.length && !looking && (
        <div class="mp-empty">
          <p class="mp-emptyhead">No home network found yet</p>
          <p class="dk-muted">OpsDesk looks from servers that are on one. A rented server has none.</p>
          <button type="button" class="dk-btn" disabled={act.busy} onClick={look}>Look now</button>
        </div>
      )}
      {d && (nets.length > 0 || away.length > 0) && (
        <div class="mp-split">
          <MapTable
            nets={nets}
            away={away}
            sel={sel}
            busy={act.busy}
            phone={phone}
            onSel={pick}
            onOpen={goMachine}
            onWake={wake}
            onForget={forget}
            onNet={setNet}
          />
          <aside class={`dk-card mp-detail${at || awayAt ? " mp-open" : ""}`} aria-label="Device details">
            {at || awayAt ? (
              <Detail
                node={at?.n ?? null}
                net={at?.net ?? null}
                away={awayAt}
                job={at ? jobs[`wake:${at.n.id}`] : undefined}
                act={act}
                onClose={() => setSel("")}
                onOpen={goMachine}
                onWake={wake}
                onForget={forget}
                onSave={save}
              />
            ) : (
              <p class="dk-muted">Choose a device in the table, or a block in the picture.</p>
            )}
          </aside>
        </div>
      )}
      {phone && (at || awayAt) && (
        <button type="button" class="mp-scrim" aria-label="Close details" onClick={() => setSel("")} />
      )}
      </div>
    </div>
  );
}
