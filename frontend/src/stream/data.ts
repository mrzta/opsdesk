import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { read } from "../api";
import { failText } from "../crash";
import { onStream, useAttention, useDevices, useRates } from "../store";
import type { AttentionItem, Device, TimelineData } from "../types";
import type { ClientHistory } from "../views/device/vpn-chart";

export type StreamHistory = {
  name: string;
  points: number[];
  starts: number[];
  labels: string[];
  missing: boolean[];
  hasData: boolean;
};

export type StreamRibbon = {
  device: Device;
  history: StreamHistory | null;
  problems: AttentionItem[];
};

export function useStreamData() {
  const { devices, loaded, error } = useDevices();
  const attention = useAttention();
  const rates = useRates();
  const [timeline, setTimeline] = useState<TimelineData | null>(null);
  const [timelineError, setTimelineError] = useState("");
  const [histories, setHistories] = useState<Record<string, StreamHistory>>({});
  const historiesRef = useRef(histories);
  historiesRef.current = histories;
  const [historyError, setHistoryError] = useState("");
  const active = useMemo(() => attention.items.filter((item) => !item.dismissed), [attention.items]);

  // Own 6-item timeline read so it never collides with TimelineView's shared filter in store.ts.
  useEffect(() => {
    let live = true;
    let soon: ReturnType<typeof setTimeout> | undefined;
    const load = () => {
      void read<TimelineData>("timeline.feed", { limit: 6 }).then(
        (res) => live && (setTimeline(res), setTimelineError("")),
        (err) => live && setTimelineError(failText(err)),
      );
    };
    load();
    const offActivity = onStream("activity", () => {
      clearTimeout(soon);
      soon = setTimeout(load, 1500);
    });
    const offHello = onStream("hello", load);
    return () => {
      live = false;
      clearTimeout(soon);
      offActivity();
      offHello();
    };
  }, []);

  const clientKey = devices.map((device) => `${device.id}:${device.vpn?.name ?? ""}`).join("|");
  useEffect(() => {
    let live = true;
    const clients = devices.filter((device) => !!device.vpn?.name);
    if (!clients.length) {
      setHistories({});
      setHistoryError("");
      return () => { live = false; };
    }
    setHistoryError("");
    const kept = new Set(clients.map((device) => device.id));
    setHistories((old) => {
      const next: Record<string, StreamHistory> = {};
      let pruned = false;
      for (const [id, h] of Object.entries(old)) {
        if (kept.has(id)) next[id] = h;
        else pruned = true;
      }
      return pruned ? next : old;
    });
    // Only fetch histories for devices we do not already hold (or whose VPN name changed).
    const todo = clients.filter((d) => historiesRef.current[d.id]?.name !== d.vpn!.name);
    if (!todo.length) return () => { live = false; };
    let index = 0;
    const batch: Record<string, StreamHistory> = {};
    let flushTimer: ReturnType<typeof setTimeout> | undefined;
    const flush = () => {
      flushTimer = undefined;
      if (!live || !Object.keys(batch).length) return;
      const chunk = { ...batch };
      for (const k of Object.keys(chunk)) delete batch[k];
      setHistories((old) => ({ ...old, ...chunk }));
    };
    const next = () => {
      if (!live || index >= todo.length) {
        if (Object.keys(batch).length) flush();
        return;
      }
      const device = todo[index++];
      void read<ClientHistory>("activity.client_history", { name: device.vpn!.name, range_key: "24h" }).then(
        (result) => {
          if (!live) return;
          batch[device.id] = {
            name: device.vpn!.name,
            points: result.points.map((point) => point.rx + point.tx),
            starts: result.points.map((point) => point.start),
            labels: result.points.map((point) => point.label),
            missing: result.points.map((point) => point.rx + point.tx === 0),
            hasData: result.points.some((point) => point.rx + point.tx > 0),
          };
          if (!flushTimer) flushTimer = setTimeout(flush, 50);
          next();
        },
        (err) => {
          if (!live) return;
          setHistoryError((err as Error).message);
          next();
        },
      );
    };
    for (let n = 0; n < 4; n++) next();
    return () => {
      live = false;
      clearTimeout(flushTimer);
    };
  }, [clientKey]);

  const ribbons: StreamRibbon[] = useMemo(() => {
    const byTarget = new Map<string, AttentionItem[]>();
    for (const item of active) {
      if (item.target.kind !== "device") continue;
      let list = byTarget.get(item.target.id);
      if (!list) {
        list = [];
        byTarget.set(item.target.id, list);
      }
      list.push(item);
    }
    return devices.map((device) => {
      const p1 = byTarget.get(device.id) ?? [];
      const p2 = device.host_id && device.host_id !== device.id ? byTarget.get(device.host_id) ?? [] : [];
      return {
        device,
        history: histories[device.id] ?? null,
        problems: p2.length ? [...p1, ...p2] : p1,
      };
    });
  }, [devices, histories, active]);

  return {
    devices,
    devicesLoaded: loaded,
    devicesError: error,
    attention: active,
    attentionLoaded: attention.loaded,
    attentionError: attention.error,
    rates,
    timeline,
    timelineError,
    histories,
    historyError,
    ribbons,
  };
}

export function ribbonTone(ribbon: StreamRibbon): "ok" | "warn" | "bad" | "idle" {
  if (ribbon.problems.some((item) => item.severity === "critical" || item.tone === "bad")) return "bad";
  if (ribbon.problems.length || ribbon.device.state.tone === "warn") return "warn";
  if (ribbon.device.state.tone === "ok") return "ok";
  return "idle";
}

export function brokenRibbon(ribbon: StreamRibbon): boolean {
  const device = ribbon.device;
  if (!device.managed) return false;
  if (["phone", "tablet", "laptop", "tv"].includes(device.type)) return false;
  return ribbon.device.state.key === "not_connected" ||
    ribbon.device.state.key === "down" ||
    ribbon.device.state.tone === "bad";
}

/** Trouble first, then the busiest of the last day. */
export function rankRibbons(ribbons: StreamRibbon[]): StreamRibbon[] {
  const list = [...ribbons].sort((a, b) => {
    const ta = ribbonTone(a) === "bad" ? 2 : ribbonTone(a) === "warn" ? 1 : 0;
    const tb = ribbonTone(b) === "bad" ? 2 : ribbonTone(b) === "warn" ? 1 : 0;
    if (ta !== tb) return tb - ta;
    const va = a.history?.points.reduce((n, p) => n + p, 0) ?? 0;
    const vb = b.history?.points.reduce((n, p) => n + p, 0) ?? 0;
    return vb - va;
  });
  return list;
}

/** The traffic of all devices together, hour by hour. */
export function aggregateDay(ribbons: StreamRibbon[]): { sums: number[]; missing: boolean[]; labels: string[] } {
  const sums = Array<number>(24).fill(0);
  const missing = Array<boolean>(24).fill(true);
  let labels: string[] = [];
  for (const item of ribbons) {
    if (!item.history) continue;
    if (!labels.length) labels = item.history.starts.map((start) =>
      new Date(start * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false }),
    );
    item.history.points.forEach((bytes, index) => {
      if (!item.history!.missing[index]) missing[index] = false;
      if (!item.history!.missing[index]) sums[index] += bytes;
    });
  }
  return { sums, missing, labels };
}
