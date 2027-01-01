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
  /** How long ago it was heard, like "5 m ago", and when. */
  seen_ago?: string;
  last_seen?: number;
  online_since?: number;
  /** Where it connects from now, or did last: a place, or the address. */
  from_display?: string;
  created_ts?: number;
  type: string;
  type_label?: string;
  tunnel: string;
  rate_up: number;
  rate_down: number;
  today_h: string;
  month_h: string;
  expiry: { state: string; label: string; when?: number; left_secs?: number };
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

/** How a part of the server is, in the server's own words. */
export type PartState = { key: string; label: string; tone: "ok" | "warn" | "bad" | "idle"; since: number; detail: string };
export type Summary = {
  vpn: { state: PartState; port: number | null; up_since: number };
  dns: { state: PartState; service: { installed: boolean }; blocking: { enabled: boolean; queries_today: number; blocked_pct_today: number } };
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
export const readSummary = () => read<{ network: Summary }>("network.summary").then((r) => r.network);

export const count = (n: number, one: string, more = `${one}s`) => `${n} ${n === 1 ? one : more}`;
/** "a, b and c", or with more than `most` "a, b and 4 more". */
export function names(all: string[], most = Infinity): string {
  if (all.length > most) return `${all.slice(0, most - 1).join(", ")} and ${all.length - most + 1} more`;
  return all.length > 1 ? `${all.slice(0, -1).join(", ")} and ${all[all.length - 1]}` : all[0] ?? "";
}

export function rate(perSecond: number): string {
  if (perSecond < 1) return "0 B/s";
  const units = ["B", "KB", "MB", "GB"];
  const i = Math.min(units.length - 1, Math.floor(Math.log(perSecond) / Math.log(1000)));
  const n = perSecond / 1000 ** i;
  return `${n < 10 && i ? n.toFixed(1) : Math.round(n)} ${units[i]}/s`;
}
/** A time span in one unit, as people say it: "3 hours". */
export function spell(secs: number): string {
  if (secs < 3600) return count(Math.max(1, Math.round(secs / 60)), "minute");
  return secs < 86_400 ? count(Math.round(secs / 3600), "hour") : count(Math.round(secs / 86_400), "day");
}
const age = (ts: number) => Math.max(0, Date.now() / 1000 - ts);
export const ago = (ts: number) => (age(ts) < 60 ? "just now" : age(ts) < 30 * 86_400 ? `${spell(age(ts))} ago` : day(ts));
const date = (ts: number) => new Date(ts * 1000).toLocaleDateString(undefined, { day: "numeric", month: "short" });

/** In few words: is it there, and if not, since when. */
export function seen(d: Device): string {
  if (d.state === "disabled") return "Turned off";
  if (d.state === "online") return "Online";
  if (d.state === "never") return "Never connected";
  return d.last_seen ? ago(d.last_seen) : d.state_text.replace(/^(last )?seen /i, "");
}
/** When the access of a device ends, or "" when it does not. */
export function ends(d: Device): string {
  const { state, when, left_secs, label } = d.expiry;
  if (state === "expired") return "Access ended";
  if (state !== "active") return "";
  return !when ? label : (left_secs ?? Infinity) < 86_400 ? `Ends in ${spell(left_secs!)}` : `Ends ${date(when)}`;
}

/** With the time, for what somebody has to recognise. */
export const moment = (ts: number) => new Date(ts * 1000).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
export const day = (ts: number) => new Date(ts * 1000).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
