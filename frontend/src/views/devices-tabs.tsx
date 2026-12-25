// The heading of Devices, the same on its two tabs, on the website and in the Windows app: a list and a map.
import { type HeadTab } from "../page-head";
import { useDevices } from "../store";
import type { Device } from "../types";

type Here = "list" | "map";

export const needsAttention = (d: Device) => d.state.tone === "bad" || d.state.tone === "warn" || !!d.updates?.security;

function deviceTabs(here: Here): HeadTab[] {
  return [
    { label: "List", href: "/app/devices", on: here === "list" },
    { label: "Map", href: "/app/devices/map", on: here === "map" },
  ];
}

/** What PageHead needs, apart from the buttons. */
export function useDevicesHead(here: Here) {
  const { devices, loaded } = useDevices();
  const tabs = deviceTabs(here);
  const online = devices.filter((d) => d.state.tone === "ok").length;
  const needs = devices.filter(needsAttention).length;
  const status = loaded ? `${online} of ${devices.length} online${needs ? `, ${needs} ${needs === 1 ? "needs" : "need"} attention` : ""}` : "";
  const tone = !loaded || !needs ? undefined : devices.some((d) => d.state.tone === "bad") ? ("bad" as const) : ("warn" as const);
  return { title: "Devices", status, tone, tabs };
}
