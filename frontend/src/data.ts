// What the page shows: the devices and the exit nodes, read again every few seconds while it is open.
import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { read } from "./api";
import { failText } from "./crash";

/** What may be reached besides the internet. No mode: no rule, so the switches in Settings count. */
export type Rule = { mode: "" | "none" | "own" | "some" | "all"; devices: string[]; people: string[]; lan: boolean };

export type Device = {
  name: string;
  display: string;
  ip: string;
  /** What the other devices can type instead of the address; "" while nobody chose an ending for the names. */
  host: string;
  enabled: boolean;
  online: boolean;
  state: "online" | "offline" | "never" | "disabled";
  state_text: string;
  type: string;
  tunnel: string;
  rate_up: number;
  rate_down: number;
  today_h: string;
  month_h: string;
  expiry: { state: string; label: string };
  /** The network that this PC offers to the other devices. */
  share?: { net: string; state: "" | "asked" | "on" | "refused"; all: boolean; exit?: "" | "asked" | "on" | "refused" };
  /** Whose it is; "": nobody's. */
  person: string;
  /** Somebody signed in with the app on it. */
  by_app: boolean;
  /** The rule that counts for it: its own, or that of its person. */
  reach: Rule & { from: "" | "device" | "person" };
  /** The page is open on this device, through the VPN. */
  this_device?: boolean;
};

export type Exit = { name: string; exit: boolean; alive?: boolean; lost: number; provider?: string; place?: string; problem: string; devices: string[] };
export type Links = {
  nodes: Exit[];
  exits: Record<string, string>;
  dns: Record<string, { ok: boolean; text: string; direct?: boolean }>;
  fallback: string[];
  home: string[];
  devices: { name: string; full: boolean }[];
};

/** Read again every `secs` while the page can be seen. */
export function usePoll<T>(load: () => Promise<T>, secs: number) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState("");
  const turn = useRef(0);
  const again = useCallback(async () => {
    const mine = ++turn.current;
    try {
      const got = await load();
      if (mine !== turn.current) return; // a newer answer is on its way
      setData(got);
      setError("");
    } catch (e) {
      if (mine === turn.current) setError(failText(e));
    }
  }, []);
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout>;
    let done = false;
    const next = async () => {
      if (!document.hidden) await again();
      if (!done) timer = setTimeout(next, secs * 1000);
    };
    const seen = () => !document.hidden && void again();
    void next();
    document.addEventListener("visibilitychange", seen);
    return () => {
      done = true;
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", seen);
    };
  }, []);
  return { data, error, again };
}

/** Read once, and again after a change. */
export function useRead<T>(load: () => Promise<T>) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState("");
  const again = () => load().then((r) => (setData(r), setError("")), (e) => setError(failText(e)));
  useEffect(() => void again(), []);
  return { data, error, again };
}

export const readDevices = () => read<{ clients: Device[] }>("clients.list", { with_spark: false }).then((r) => r.clients);
/** The address that devices connect to. */
export const readHost = () => read<{ settings: { host: string } }>("server.settings").then((r) => r.settings.host);
export type Person = {
  name: string;
  email: string;
  on: boolean;
  created: number;
  seen: number;
  reach: Rule;
  devices: { name: string; display: string; state: Device["state"]; state_text: string }[];
  /** Their newest link, if there is one. */
  invite: { state: "active" | "used" | "expired"; expires: number; used: number; used_from: string } | null;
};
export const readPeople = () => read<{ people: Person[] }>("people.list").then((r) => r.people);
export const readLinks = () => read<Links>("links.list");

export function rate(perSecond: number): string {
  if (perSecond < 1) return "0 B/s";
  const units = ["B", "KB", "MB", "GB"];
  const i = Math.min(units.length - 1, Math.floor(Math.log(perSecond) / Math.log(1000)));
  const n = perSecond / 1000 ** i;
  return `${n < 10 && i ? n.toFixed(1) : Math.round(n)} ${units[i]}/s`;
}
/** With the time, for what somebody has to recognise. */
export const moment = (ts: number) => new Date(ts * 1000).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
export const day = (ts: number) => new Date(ts * 1000).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
