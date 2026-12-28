// One store for every view: loaded from /api/v1, then kept current by stream events
// (device, attention, attention_headline, rates, activity, network, service, alerts, job). Views never mix in state from anywhere else.
import { useEffect, useState } from "preact/hooks";
import { ApiFailure, read, session } from "./api";
import type {
  AlertsRecord,
  AttentionHeadline,
  AttentionItem,
  Device,
  Job,
  NetworkRecord,
  Rates,
  Service,
  TimelineData,
  TimelineFilter,
} from "./types";
import { failText } from "./crash";
import { save, saved } from "./storage";
import type { Tone } from "./types";

export type CachedVpn = { key: string; tone: Tone; online: number; total: number; at: number };
const VPN_CACHE_KEY = "opsdesk.vpnState";

function readCachedVpn(): CachedVpn | null {
  const raw = saved(VPN_CACHE_KEY);
  if (!raw) return null;
  try {
    const p = JSON.parse(raw) as Partial<CachedVpn>;
    if (
      typeof p.key === "string" &&
      typeof p.tone === "string" &&
      typeof p.online === "number" &&
      typeof p.total === "number" &&
      typeof p.at === "number" &&
      p.at > 0
    ) {
      return { key: p.key, tone: p.tone, online: p.online, total: p.total, at: p.at };
    }
  } catch {
    // ignore bad cached value
  }
  return null;
}

type Listener = () => void;


const devices = new Map<string, Device>();
let loaded = false;
let error = "";

const attention = new Map<string, AttentionItem>();
let headline: AttentionHeadline | null = null;
let attentionLoaded = false;
let attentionWanted = false;
let attentionError = "";


let network: NetworkRecord | null = null;
let networkCached: CachedVpn | null = readCachedVpn();
let networkWanted = false;
let networkError = "";
let networkTimedOut = false;
let networkTimer: ReturnType<typeof setTimeout> | undefined;

function cacheVpn(n: NetworkRecord) {
  const c: CachedVpn = {
    key: n.vpn.state.key,
    tone: n.vpn.state.tone,
    online: n.vpn.peers_online,
    total: n.vpn.peers_total,
    at: Date.now(),
  };
  networkCached = c;
  save(VPN_CACHE_KEY, JSON.stringify(c));
}

function waitNetwork() {
  if (network || networkTimer) return;
  networkTimer = setTimeout(() => {
    networkTimer = undefined;
    if (!network) {
      networkTimedOut = true;
      emit("network");
    }
  }, 30000);
}

function clearNetworkWait() {
  clearTimeout(networkTimer);
  networkTimer = undefined;
  networkTimedOut = false;
}

const services = new Map<string, Service>();
let slowMs = 1000;
let servicesLoaded = false;
let servicesWanted = false;
let servicesError = "";

let alertsRec: AlertsRecord | null = null;
let alertsWanted = false;
let alertsError = "";

const jobs = new Map<string, Job>();
let jobsWanted = false;

// The activity timeline: loaded for one filter, and again when an "activity" event arrives.
let timelineFilter: TimelineFilter = {};
let timeline: TimelineData | null = null;
let timelineError = "";
let timelineSeq = 0;
let timelineWatchers = 0;
let timelineSoon: ReturnType<typeof setTimeout> | undefined;

let rates: Rates | null = null;

let streamState: "connecting" | "live" | "retrying" = "connecting";
let downSince = Date.now(); // when the live link was last lost (or first asked for); 0 while it is live
let retryTimer: ReturnType<typeof setTimeout> | undefined;
let retries = 0;
const RETRY_S = [2, 5, 10, 20, 30, 60]; // a closed link is opened again after these pauses, then every minute
// Who shows what: a change draws only the parts that use it, and a list keeps its identity until it changes.
type Slice = "devices" | "attention" | "network" | "services" | "alerts" | "jobs" | "timeline" | "rates" | "stream";
const listeners = new Map<Listener, Slice[]>();
let deviceList: Device[] = [];
let attentionList: AttentionItem[] = [];
let serviceList: Service[] = [];
let es: EventSource | null = null;
let watched = "";
let skewMs = 0; // server clock minus browser clock, so "3 min ago" is right on a skewed PC

function emit(...changed: Slice[]) {
  if (changed.includes("devices")) deviceList = [...devices.values()];
  if (changed.includes("attention")) attentionList = [...attention.values()];
  if (changed.includes("services")) serviceList = [...services.values()];
  for (const [l, uses] of listeners) if (uses.some((u) => changed.includes(u))) l();
}

/** A map filled from a full list and kept by the stream. What the stream says while a list is on its way
 * is newer than that list, and a list asked earlier never replaces one asked later. */
function liveMap<V extends { id: string }>(map: Map<string, V>) {
  const waiting = new Set<Map<string, V | null>>();
  let asked = 0;
  let got = 0;
  const put = (id: string, value: V | null) => void (value ? map.set(id, value) : map.delete(id));
  return {
    change(id: string, value: V | null) {
      put(id, value);
      for (const since of waiting) since.set(id, value);
    },
    /** null: a newer list is already in. */
    async fill<R>(ask: () => Promise<R>, rows: (res: R) => V[]): Promise<R | null> {
      const turn = ++asked;
      const since = new Map<string, V | null>();
      waiting.add(since);
      try {
        const res = await ask();
        if (turn < got) return null;
        got = turn;
        map.clear();
        for (const row of rows(res)) map.set(row.id, row);
        for (const [id, value] of since) put(id, value);
        return res;
      } finally {
        waiting.delete(since);
      }
    },
  };
}
const liveDevices = liveMap(devices);
const liveAttention = liveMap(attention);
let headlines = 0; // how many the stream has sent

let loading: Promise<void> | null = null;

/** Read the devices. Everyone who asks at the same moment gets the one answer. */
export function load(): Promise<void> {
  loading ??= loadNow().finally(() => { loading = null; });
  return loading;
}

async function loadNow() {
  try {
    const res = await liveDevices.fill(() => read<{ devices: Device[]; time: number }>("devices.list"), (r) => r.devices);
    if (!res) return;
    skewMs = res.time * 1000 - Date.now();
    loaded = true;
    error = "";
  } catch (e) {
    error = failText(e);
  }
  emit("devices");
}

export async function loadAttention() {
  attentionWanted = true;
  try {
    const before = headlines;
    const res = await liveAttention.fill(
      () => read<{ items: AttentionItem[]; headline: AttentionHeadline; time: number }>("attention.list"),
      (r) => r.items,
    );
    if (!res) return;
    skewMs = res.time * 1000 - Date.now();
    if (before === headlines) headline = res.headline;
    attentionLoaded = true;
    attentionError = "";
  } catch (e) {
    attentionError = failText(e);
  }
  emit("attention");
}

let networkAsked = 0;
let networkGot = 0;
export async function loadNetwork() {
  networkWanted = true;
  waitNetwork();
  const turn = ++networkAsked;
  try {
    const res = await read<{ network: NetworkRecord; time: number }>("network.summary");
    // An older answer that comes in last must not undo a newer one.
    if (turn < networkGot) return;
    networkGot = turn;
    skewMs = res.time * 1000 - Date.now();
    network = res.network;
    networkError = "";
    clearNetworkWait();
    cacheVpn(network);
  } catch (e) {
    if (turn < networkGot) return;
    networkError = failText(e);
  }
  emit("network");
}

const liveServices = liveMap(services);
export async function loadServices() {
  servicesWanted = true;
  try {
    const res = await liveServices.fill(
      () => read<{ services: Service[]; slow_ms: number; time: number }>("network.services"),
      (r) => r.services,
    );
    if (!res) return;
    skewMs = res.time * 1000 - Date.now();
    slowMs = res.slow_ms;
    servicesLoaded = true;
    servicesError = "";
  } catch (e) {
    servicesError = failText(e);
  }
  emit("services");
}

let alertsAsked = 0;
let alertsGot = 0;
export async function loadAlerts() {
  alertsWanted = true;
  const turn = ++alertsAsked;
  try {
    const res = await read<{ alerts: AlertsRecord; time: number }>("alerts.view");
    if (turn < alertsGot) return;
    alertsGot = turn;
    skewMs = res.time * 1000 - Date.now();
    alertsRec = res.alerts;
    alertsError = "";
  } catch (e) {
    if (turn < alertsGot) return;
    alertsError = failText(e);
  }
  emit("alerts");
}

export async function loadJobs() {
  jobsWanted = true;
  try {
    const res = await read<{ job: Job; time: number }>("timeline.audit_job");
    skewMs = res.time * 1000 - Date.now();
    jobs.set(res.job.id, res.job);
    if (res.job.running || (res.job as { state?: string }).state === "running") busyJobs.add(res.job.id);
    else busyJobs.delete(res.job.id);
  } catch (e) {
    console.warn("timeline.audit_job failed", failText(e));
  }
  emit("jobs");
}

export async function loadTimeline(filter?: TimelineFilter) {
  if (filter) timelineFilter = filter;
  const seq = ++timelineSeq;
  try {
    const f = timelineFilter;
    const res = await read<TimelineData & { time: number }>("timeline.feed", Object.fromEntries(Object.entries(f).filter(([, v]) => v)));
    if (seq !== timelineSeq) return; // a newer filter was asked for meanwhile
    skewMs = res.time * 1000 - Date.now();
    timeline = res;
    timelineError = "";
  } catch (e) {
    if (seq !== timelineSeq) return;
    timelineError = failText(e);
  }
  emit("timeline");
}

function setRates(t: Rates | undefined) {
  if (!t) return false;
  if (rates && rates.down === t.down && rates.up === t.up && rates.online === t.online && rates.total === t.total) {
    return false;
  }
  rates = t;
  return true;
}

type StreamSub = { event: string; on: (ev: Event) => void };
const extraEvents = new Set<StreamSub>();
const helloHooks: (() => void)[] = [];

/** One bad message is skipped and logged: it must not stop the ones after it. */
function guarded(event: string, fn: (ev: Event) => void): (ev: Event) => void {
  return (ev) => {
    try {
      fn(ev);
    } catch (e) {
      console.warn(`live update "${event}" skipped`, e);
    }
  };
}

/** Other stores (settings, jobs, ...) listen on the one stream through this. */
export function onStream(event: string, fn: (data: unknown) => void) {
  const sub: StreamSub = { event, on: guarded(event, (ev) => fn(JSON.parse((ev as MessageEvent).data))) };
  extraEvents.add(sub);
  es?.addEventListener(event, sub.on);
  return () => {
    extraEvents.delete(sub);
    es?.removeEventListener(event, sub.on);
  };
}

/** Called on every (re)connection: refetch, since earlier events are not replayed. */
export function onHello(fn: () => void) {
  helloHooks.push(fn);
}

const HIDDEN_MS = 30_000;
let hiddenTimer: ReturnType<typeof setTimeout> | undefined;
const busyJobs = new Set<string>();

/** A tab hidden for a while closes its live link: the server keeps only a few per sign-in, and more tabs
 * would keep taking them from each other. Shown again, it connects and reads the lists afresh. */
function restWhenHidden() {
  clearTimeout(hiddenTimer);
  if (!document.hidden) return;
  hiddenTimer = setTimeout(() => {
    if (busyJobs.size) return restWhenHidden(); // a job's end is said only once: stay for it
    clearTimeout(retryTimer);
    es?.close();
    streamState = "connecting";
    downSince = 0;
    emit("stream");
  }, HIDDEN_MS);
}

function connect() {
  clearTimeout(retryTimer);
  es?.close();
  busyJobs.clear();
  restWhenHidden();
  const url = "/api/stream" + (watched ? `?host=${encodeURIComponent(watched)}` : "");
  es = new EventSource(url);
  if (streamState === "live") downSince = Date.now();
  streamState = "connecting";
  const source = es;
  const on = (event: string, fn: (ev: Event) => void) => source.addEventListener(event, guarded(event, fn));
  for (const sub of extraEvents) source.addEventListener(sub.event, sub.on);
  on("hello", (ev) => {
    streamState = "live";
    try {
      const data = JSON.parse((ev as MessageEvent).data) as { tiles?: Rates };
      setRates(data.tiles);
    } catch {
      // ignore malformed hello payload
    }
    // events before this connection are not replayed: start from the full lists
    void load();
    if (attentionWanted) void loadAttention();
    if (networkWanted) void loadNetwork();
    if (servicesWanted) void loadServices();
    if (alertsWanted) void loadAlerts();
    if (jobsWanted) void loadJobs();
    if (timelineWatchers) void loadTimeline();
    for (const fn of helloHooks) {
      try {
        fn();
      } catch (e) {
        console.warn("[opsdesk] a reconnect step failed", e); // the others still run
      }
    }
    retries = 0;
    downSince = 0;
    emit("stream", "rates");
  });
  on("rates", (ev) => {
    const data = JSON.parse((ev as MessageEvent).data) as { tiles?: Rates };
    if (setRates(data.tiles)) emit("rates");
  });
  on("device", (ev) => {
    const d = JSON.parse((ev as MessageEvent).data) as Device;
    liveDevices.change(d.id, d);
    emit("devices");
  });
  on("device_removed", (ev) => {
    liveDevices.change(JSON.parse((ev as MessageEvent).data).id, null);
    emit("devices");
  });
  on("attention", (ev) => {
    const item = JSON.parse((ev as MessageEvent).data) as AttentionItem;
    liveAttention.change(item.id, item);
    emit("attention");
  });
  on("attention_removed", (ev) => {
    liveAttention.change(JSON.parse((ev as MessageEvent).data).id, null);
    emit("attention");
  });
  on("attention_headline", (ev) => {
    headline = JSON.parse((ev as MessageEvent).data) as AttentionHeadline;
    headlines++;
    emit("attention");
  });
  on("network", (ev) => {
    network = JSON.parse((ev as MessageEvent).data) as NetworkRecord;
    networkGot = ++networkAsked; // an answer still on its way is older than this
    networkError = "";
    clearNetworkWait();
    cacheVpn(network);
    emit("network");
  });
  on("service", (ev) => {
    const s = JSON.parse((ev as MessageEvent).data) as Service;
    liveServices.change(s.id, s);
    emit("services");
  });
  on("service_removed", (ev) => {
    liveServices.change(JSON.parse((ev as MessageEvent).data).id, null);
    emit("services");
  });
  on("alerts", (ev) => {
    alertsRec = JSON.parse((ev as MessageEvent).data) as AlertsRecord;
    alertsGot = ++alertsAsked;
    alertsError = "";
    emit("alerts");
  });
  on("job", (ev) => {
    const j = JSON.parse((ev as MessageEvent).data) as Job;
    jobs.set(j.id, j);
    // The AI audit says `running`, the other jobs `state`.
    if (j.running || (j as { state?: string }).state === "running") busyJobs.add(j.id);
    else busyJobs.delete(j.id);
    emit("jobs");
  });
  on("job_removed", (ev) => {
    const { id } = JSON.parse((ev as MessageEvent).data) as { id: string };
    jobs.delete(id);
    busyJobs.delete(id);
    emit("jobs");
  });
  on("activity", () => {
    // The server merges, filters and counts, so ask it again, once for a burst of events.
    if (!timelineWatchers) return;
    clearTimeout(timelineSoon);
    timelineSoon = setTimeout(() => void loadTimeline(), 1500);
  });
  es.onerror = () => {
    if (source !== es) return; // an older link, already replaced
    streamState = "retrying"; // EventSource reconnects by itself while it can
    downSince ||= Date.now();
    // A refused link stays closed: ask whether the session is over (that signs out), then open it again later.
    if (source.readyState === EventSource.CLOSED) {
      clearTimeout(retryTimer);
      const wait = RETRY_S[Math.min(retries++, RETRY_S.length - 1)] * 1000;
      retryTimer = setTimeout(() => {
        session().then(
          () => connect(),
          (e) => {
            if (e instanceof ApiFailure && e.status === 401) return; // signed out: the sign-in screen takes over
            console.warn("[opsdesk] live updates still down:", failText(e));
            connect(); // fails again quickly and waits longer
          },
        );
      }, wait);
    }
    emit("stream");
  };
}

/** Open the live link again now (network back, window shown again, or the person asked). */
export function reconnectNow() {
  if (streamState === "live" && es?.readyState === EventSource.OPEN) return;
  clearTimeout(retryTimer);
  retries = 0;
  connect();
}

addEventListener("online", () => es && reconnectNow());
document.addEventListener("visibilitychange", () => {
  restWhenHidden();
  if (!document.hidden && es && es.readyState === EventSource.CLOSED) reconnectNow();
});

let watchTimer: ReturnType<typeof setTimeout> | undefined;

/** Ask the server for live samples of one managed machine while its page is open. */
export function watch(hostId: string) {
  clearTimeout(watchTimer);
  if (hostId === watched && es) return;
  if (!hostId) {
    // Switching from one machine to another calls watch("") then watch(nextId) in the same commit:
    // delay teardown briefly so A -> B does not reconnect the global stream twice.
    watchTimer = setTimeout(() => {
      if (!watched) return;
      watched = "";
      connect();
    }, 60);
    return;
  }
  watched = hostId;
  connect();
}

export function start() {
  if (!es) connect();
  if (!loaded) void load();
}

export function serverNow(): number {
  return Math.floor((Date.now() + skewMs) / 1000);
}

function useStoreSubscribe(uses: Slice[], onStart?: () => void) {
  const [, force] = useState(0);
  useEffect(() => {
    const l = () => force((n) => n + 1);
    listeners.set(l, uses);
    start();
    onStart?.();
    return () => void listeners.delete(l);
  }, []);
}

export function useDevices() {
  useStoreSubscribe(["devices", "stream"]);
  return { devices: deviceList, loaded, error, streamState };
}

export function useAttention() {
  useStoreSubscribe(["attention"], () => {
    if (!attentionLoaded && !attentionWanted) void loadAttention();
  });
  return { items: attentionList, headline, loaded: attentionLoaded, error: attentionError };
}

export function useNetwork() {
  useStoreSubscribe(["network"], () => {
    if (!network && !networkWanted) void loadNetwork();
    else if (!network) waitNetwork();
  });
  return { network, error: networkError, cached: networkCached, timedOut: networkTimedOut };
}

export function useServices() {
  useStoreSubscribe(["services"], () => {
    if (!servicesLoaded && !servicesWanted) void loadServices();
  });
  return { services: serviceList, slowMs, loaded: servicesLoaded, error: servicesError };
}

export function useAlerts() {
  useStoreSubscribe(["alerts"], () => {
    if (!alertsRec && !alertsWanted) void loadAlerts();
  });
  return { alerts: alertsRec, error: alertsError };
}

export function useJob(id: string) {
  useStoreSubscribe(["jobs"], () => {
    if (!jobsWanted) void loadJobs();
  });
  return jobs.get(id) ?? null;
}

export function useTimeline(filter: TimelineFilter) {
  useStoreSubscribe(["timeline"]);
  useEffect(() => {
    timelineWatchers++;
    return () => {
      timelineWatchers--;
      if (!timelineWatchers) clearTimeout(timelineSoon);
    };
  }, []);
  useEffect(() => void loadTimeline(filter), [JSON.stringify(filter)]);
  return { data: timeline, error: timelineError };
}

/** The live link: its state, and since when it is down (0 while it is live). */
export function useStream() {
  useStoreSubscribe(["stream"]);
  return { state: streamState, downSince };
}

export function useRates() {
  useStoreSubscribe(["rates"]);
  return rates;
}

export function currentRates(): Rates | null {
  return rates;
}

/** Re-render every `secs` seconds, for "3 min ago" labels. */
export function useTick(secs = 15) {
  const [, force] = useState(0);
  useEffect(() => {
    const tell = () => !document.hidden && force((n) => n + 1); // nobody looks at a hidden window
    const t = setInterval(tell, secs * 1000);
    document.addEventListener("visibilitychange", tell);
    return () => {
      clearInterval(t);
      document.removeEventListener("visibilitychange", tell);
    };
  }, [secs]);
}
