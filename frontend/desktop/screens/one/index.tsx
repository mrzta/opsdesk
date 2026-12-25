import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { onSchemeChange } from "../../../src/scheme";
import { call, read } from "../../../src/api";
import { useAttention, useDevices, loadAttention } from "../../../src/store";
import type { ClientHistory } from "../../../src/views/device/vpn-chart";
import type { AttentionItem } from "../../../src/types";
import { openTarget, sortForYou } from "../../attention";
import { goHome } from "../../nav";
import { usePhone } from "../stream/phone";
import { Explain } from "../updates/explain";
import "./one.css";

type History = { points: number[]; missing: boolean[] };

function tone(item: AttentionItem): "bad" | "warn" | "good" {
  if (item.severity === "critical" || item.tone === "bad") return "bad";
  if (item.severity === "warning" || item.tone === "warn") return "warn";
  return "good";
}

/** The last 24 hours of traffic as a line, with a light that travels along it. */
function drawLine(canvas: HTMLCanvasElement, sums: number[], colour: string, now: number, still: boolean) {
  const w = canvas.clientWidth, h = canvas.clientHeight, dpr = Math.min(2, devicePixelRatio || 1);
  if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
  }
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);
  const max = Math.max(1, ...sums), last = sums.length - 1;
  const at = (place: number) => {
    const from = Math.min(last - 1, Math.floor(place * last)), part = place * last - from;
    const ease = part * part * (3 - 2 * part);
    return h - 10 - (sums[from] + (sums[from + 1] - sums[from]) * ease) / max * (h - 20);
  };
  ctx.strokeStyle = ctx.fillStyle = colour;
  ctx.lineWidth = 2;
  ctx.globalAlpha = 0.45;
  ctx.beginPath();
  for (let x = 0; x <= w; x += 4) ctx.lineTo(x, at(x / w));
  ctx.stroke();
  if (still) return;
  const head = (now / 9000) % 1.15;
  ctx.lineWidth = 3;
  for (let n = 0; n < 24; n++) {
    const a = head - n * 0.006, b = a - 0.006;
    if (b < 0 || a > 1) continue;
    ctx.globalAlpha = 1 - n / 24;
    ctx.beginPath();
    ctx.moveTo(a * w, at(a));
    ctx.lineTo(b * w, at(b));
    ctx.stroke();
  }
  if (head <= 1) {
    ctx.globalAlpha = 1;
    ctx.beginPath();
    ctx.arc(head * w, at(head), 5, 0, Math.PI * 2);
    ctx.fill();
  }
}

export function Screen({ path }: { path: string }) {
  const { items, loaded: attentionLoaded, error: attentionError } = useAttention();
  const { devices, loaded: devicesLoaded, error: devicesError } = useDevices();
  const ranked = useMemo(() => sortForYou(items.filter((item) => !item.dismissed)), [items]);
  const rankedRef = useRef(ranked);
  rankedRef.current = ranked;
  const knownRef = useRef<AttentionItem[]>([]);
  const [selectedId, setSelectedId] = useState("");
  const [held, setHeld] = useState<AttentionItem | null>(null);
  const [listOpen, setListOpen] = useState(false);
  const [leaving, setLeaving] = useState(false);
  const [actionError, setActionError] = useState("");
  const [busy, setBusy] = useState(false);
  const leavingRef = useRef(false);
  const canvas = useRef<HTMLCanvasElement>(null);
  const phone = usePhone();
  const reduced = useMemo(() => matchMedia("(prefers-reduced-motion: reduce)").matches, []);
  const [histories, setHistories] = useState<Record<string, History>>({});
  const [historyError, setHistoryError] = useState("");

  useEffect(() => {
    const match = /^\/needs(?:\/([^/]+))?$/.exec(path);
    const id = match?.[1] ? decodeURIComponent(match[1]) : "";
    if (id) setSelectedId(id);
  }, [path]);

  useEffect(() => {
    if (!selectedId && ranked.length) setSelectedId(ranked[0].id);
  }, [ranked, selectedId]);

  useEffect(() => {
    if (!attentionLoaded) return;
    if (selectedId && !ranked.some((item) => item.id === selectedId) && !leavingRef.current) {
      const old = knownRef.current.find((item) => item.id === selectedId);
      if (old) setHeld(old);
    }
    knownRef.current = ranked;
  }, [ranked, selectedId, attentionLoaded]);

  useEffect(() => {
    let live = true;
    const clients = devices.filter((device) => !!device.vpn?.name);
    if (!devicesLoaded || !clients.length) {
      if (devicesLoaded) setHistories({});
      setHistoryError("");
      return () => { live = false; };
    }
    setHistoryError("");
    let index = 0;
    const next = () => {
      if (!live || index >= clients.length) return;
      const device = clients[index++];
      void read<ClientHistory>("activity.client_history", { name: device.vpn!.name, range_key: "24h" }).then(
        (result) => {
          if (!live) return;
          setHistories((old) => ({
            ...old,
            [device.id]: {
              points: result.points.map((point) => point.rx + point.tx),
              missing: result.points.map((point) => point.rx + point.tx === 0),
            },
          }));
          next();
        },
        (error) => {
          if (!live) return;
          setHistoryError((error as Error).message);
          next();
        },
      );
    };
    for (let n = 0; n < 4; n++) next();
    return () => { live = false; };
  }, [devicesLoaded, devices.map((device) => `${device.id}:${device.vpn?.name ?? ""}`).join("|")]);

  const aggregate = useMemo(() => {
    const sums = Array<number>(24).fill(0);
    const missing = Array<boolean>(24).fill(true);
    for (const device of devices) {
      const history = histories[device.id];
      if (!history) continue;
      history.points.forEach((value, index) => {
        if (!history.missing[index]) missing[index] = false;
        if (!history.missing[index]) sums[index] += value;
      });
    }
    return { sums, missing };
  }, [devices, histories]);

  const chosen = held && !ranked.some((item) => item.id === held.id)
    ? held
    : ranked.find((item) => item.id === selectedId) ?? ranked[0] ?? null;
  const selectedIndex = chosen ? ranked.findIndex((item) => item.id === chosen.id) : -1;
  const currentTone = chosen ? tone(chosen) : "good";
  const isSolved = !leaving && !!held && !ranked.some((item) => item.id === held.id);

  function choose(item: AttentionItem) {
    setHeld(null);
    setSelectedId(item.id);
    setListOpen(false);
  }

  function move(delta: number) {
    if (!ranked.length) return;
    const index = chosen ? ranked.findIndex((item) => item.id === chosen.id) : 0;
    const next = (Math.max(index, 0) + delta + ranked.length) % ranked.length;
    choose(ranked[next]);
  }

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.defaultPrevented || document.querySelector("dialog[open], main.dk-main[hidden]")) return; // hidden under the VPN page
      if (event.key === "Escape") {
        if (listOpen) setListOpen(false);
        else goHome();
      }
      if (listOpen || busy) return;
      if (event.key === "ArrowLeft") {
        event.preventDefault();
        move(-1);
      }
      if (event.key === "ArrowRight") {
        event.preventDefault();
        move(1);
      }
    };
    addEventListener("keydown", onKey);
    return () => removeEventListener("keydown", onKey);
  }, [ranked, chosen, listOpen, busy]);

  const hasTraffic = aggregate.sums.some((value) => value > 0);
  const sumsRef = useRef(aggregate.sums);
  sumsRef.current = aggregate.sums;

  useEffect(() => {
    if (!hasTraffic) return;
    let colour = getComputedStyle(document.documentElement).getPropertyValue("--text").trim();
    const stopScheme = onSchemeChange(() => {
      colour = getComputedStyle(document.documentElement).getPropertyValue("--text").trim();
      if (reduced) canvas.current && drawLine(canvas.current, sumsRef.current, colour, 0, true);
    });
    let frame = 0;
    const tick = (now: number) => {
      if (canvas.current && !document.hidden) drawLine(canvas.current, sumsRef.current, colour, now, false);
      frame = requestAnimationFrame(tick);
    };
    const still = () => canvas.current && drawLine(canvas.current, sumsRef.current, colour, 0, true);
    if (reduced) still();
    else frame = requestAnimationFrame(tick);
    if (reduced) addEventListener("resize", still);
    return () => {
      cancelAnimationFrame(frame);
      removeEventListener("resize", still);
      stopScheme();
    };
  }, [reduced, hasTraffic]);

  async function later(item: AttentionItem) {
    if (!item.dismissible || busy) return;
    setBusy(true);
    setActionError("");
    leavingRef.current = true;
    const oldIndex = ranked.findIndex((row) => row.id === item.id);
    setHeld(item); // stays on screen while it slides away
    setLeaving(true);
    try {
      await call("insights.dismiss", { id: item.id });
      await loadAttention();
      window.setTimeout(() => {
        const list = rankedRef.current;
        const next = list.filter((row) => row.id !== item.id);
        leavingRef.current = false;
        setLeaving(false);
        setHeld(null);
        setSelectedId(next[oldIndex]?.id ?? next[0]?.id ?? "");
        setBusy(false);
      }, reduced ? 0 : 420);
    } catch (error) {
      leavingRef.current = false;
      setLeaving(false);
      setHeld(null);
      setBusy(false);
      setActionError((error as Error).message);
    }
  }

  function nextAfterSolved() {
    setHeld(null);
    setLeaving(false);
    setSelectedId(ranked[0]?.id ?? "");
  }

  const length = chosen?.title.length ?? 0;
  const size = length > 60 ? " ot-tiny" : length > 32 ? " ot-less" : "";

  return (
    <div class={`ot-root ot-${currentTone}${leaving ? " ot-leaving" : ""}`}>
      <div class={`ot-main${size}`} key={chosen?.id ?? "none"} aria-live="polite">
        {chosen ? (
          <>
            {isSolved && <p class="ot-solved">This one is solved</p>}
            <h1>{chosen.title}</h1>
            <p class="ot-detail">{chosen.detail || chosen.subject}</p>
            {actionError && <p class="ot-error" role="alert">{actionError}</p>}
            {!isSolved && (
              <div class="ot-actions">
                <button type="button" class="dk-btn primary ot-action" onClick={() => openTarget(chosen.target)}>Open</button>
                {chosen.dismissible && (
                  <button type="button" class="dk-btn ot-action" disabled={busy} onClick={() => void later(chosen)}>
                    {busy ? "Saving…" : "Later"}
                  </button>
                )}
              </div>
            )}
            {isSolved && (
              <div class="ot-actions">
                <button type="button" class="dk-btn primary ot-action" onClick={nextAfterSolved} disabled={!ranked.length}>
                  Next
                </button>
              </div>
            )}
            {phone && !isSolved && (
              <div class="ot-explain">
                <Explain kind="finding" subject={chosen.id} label="Explain this" area="explain" key={chosen.id} />
              </div>
            )}
          </>
        ) : !attentionLoaded ? (
          <h1>{attentionError ? "Could not check what needs you" : "Checking what needs you…"}</h1>
        ) : (
          <>
            <h1>Nothing needs you</h1>
            <p class="ot-detail">There are no current problems.</p>
            <div class="ot-actions">
              <button type="button" class="dk-btn primary ot-action" onClick={goHome}>Home</button>
            </div>
          </>
        )}
      </div>
      {hasTraffic && <canvas ref={canvas} class="ot-traffic" aria-hidden="true" />}
      <nav class="ot-nav" aria-label="Problems">
        <button type="button" class="ot-text" onClick={() => move(-1)} disabled={!ranked.length || isSolved}>
          Previous
        </button>
        <button type="button" class="ot-text" onClick={() => setListOpen(true)} disabled={!ranked.length}>
          All problems
        </button>
        {chosen && ranked.length > 0 && (
          <span class="ot-count">{Math.max(1, selectedIndex + 1)} of {ranked.length}</span>
        )}
        <button type="button" class="ot-text" onClick={() => move(1)} disabled={!ranked.length || isSolved}>
          Next
        </button>
      </nav>
      {listOpen && (
        <div class="ot-panel" role="dialog" aria-modal="true" aria-label="All problems">
          <div class="ot-panel-head">
            <b>{ranked.length} problems</b>
            <button type="button" class="dk-btn ot-action" onClick={() => setListOpen(false)}>Close</button>
          </div>
          <div class="ot-list">
            {ranked.map((item) => (
              <button type="button" class={`ot-row${selectedId === item.id ? " ot-selected" : ""}`} key={item.id} onClick={() => choose(item)}>
                <b>{item.title}</b>
                <span>{item.detail || item.subject}</span>
              </button>
            ))}
          </div>
        </div>
      )}
      {(attentionError || devicesError || historyError) && !actionError && (
        <p class="ot-error ot-live-error" role="alert">Some live information is unavailable.</p>
      )}
    </div>
  );
}
