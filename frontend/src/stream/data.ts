import { useEffect, useState } from "preact/hooks";
import { read } from "../api";
import { useAttention, useDevices, useRates, useTimeline } from "../store";
import type { AttentionItem, Device } from "../types";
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
  const timeline = useTimeline({ limit: 6 });
  const [histories, setHistories] = useState<Record<string, StreamHistory>>({});
  const [historyError, setHistoryError] = useState("");
  const active = attention.items.filter((item) => !item.dismissed);

  useEffect(() => {
    let live = true;
    const clients = devices.filter((device) => !!device.vpn?.name);
    if (!clients.length) {
      setHistories({});
      setHistoryError("");
      return () => { live = false; };
    }
    setHistoryError("");
    // Devices that are gone, or have no VPN name any more, take their history with them.
    const kept = new Set(clients.map((device) => device.id));
    setHistories((old) => Object.fromEntries(Object.entries(old).filter(([id]) => kept.has(id))));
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
              name: device.vpn!.name,
              points: result.points.map((point) => point.rx + point.tx),
              starts: result.points.map((point) => point.start),
              labels: result.points.map((point) => point.label),
              missing: result.points.map((point) => point.rx + point.tx === 0),
              hasData: result.points.some((point) => point.rx + point.tx > 0),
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
  }, [devices.map((device) => `${device.id}:${device.vpn?.name ?? ""}`).join("|")]);

  const ribbons: StreamRibbon[] = devices.map((device) => ({
    device,
    history: histories[device.id] ?? null,
    problems: active.filter((item) =>
      item.target.kind === "device" &&
      (item.target.id === device.id || item.target.id === device.host_id),
    ),
  }));

  return {
    devices,
    devicesLoaded: loaded,
    devicesError: error,
    attention: active,
    attentionLoaded: attention.loaded,
    attentionError: attention.error,
    rates,
    timeline: timeline.data,
    timelineError: timeline.error,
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
