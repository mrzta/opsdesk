"""Live updates for /api/stream (Server-Sent Events).

One sampler thread reads the WireGuard counters (`fetch`) at most once per `interval` while at
least one viewer is subscribed, turns consecutive readings into per-device rates and state
changes, and fans each event out to every subscriber's queue. Ten open tabs cost the same single
helper call per second as one; with nobody connected the thread sleeps and nothing is read.

Events (all JSON; ids are "<boot>-<n>" so a reconnect can resume with Last-Event-ID):
  hello      current state, sent first to each new subscriber
  rates      every sample: per-device [up, down] bytes/s for online devices, and tile totals
  state      a device went online or offline
  handshake  a device completed a new WireGuard handshake
  tunnel     the WireGuard interface became unreachable / reachable again
  activity   a new row in the history event log (alerts, state changes, updates)
  device     one device's full record (core/devices.py) changed; the interface keeps its
             store from these (polled every devices_every seconds, sent only on change)
  device_removed      a device is gone: {"id": ...}
  attention           one attention item (core/attention.py) appeared or changed
  attention_removed   an attention item cleared: {"id": ...}
  attention_headline  the server-computed attention headline changed
  network             the one network record (core/network_view.py: VPN server, DNS, LAN access and
                      services, each with its state) changed; also re-read at once when `tunnel` flips
  service             one service check's full record changed; `service_removed` is {"id": ...}
  alerts              the one alerts record (core/alerts_view.py: destinations, events, machine rules)
  job                 one long-running job's record (the AI audit) changed; `job_removed` is {"id": ...}
"""

import json
import logging
import queue
import threading
import time
from collections import deque

log = logging.getLogger(__name__)


def sse(event_id, event, data):
    """One SSE message. `data` is JSON on a single line (json.dumps never emits newlines)."""
    head = "id: %s\n" % event_id if event_id else ""
    return "%sevent: %s\ndata: %s\n\n" % (head, event, json.dumps(data, separators=(",", ":")))


class Subscriber:
    def __init__(self, backlog, host="", owner=""):
        self.q: queue.Queue[str] = queue.Queue(maxsize=200)
        self.backlog = backlog
        self.host = host
        self.owner = owner  # the browser session; its stale streams make way for its new ones
        self.closed = False  # set when its queue overflowed: the client reconnects and resumes


class KeyedPoller:
    """Polls a list of keyed dicts (`id` field) and publishes only records that changed since the
    last poll. The first poll after creation or `reset()` sets the baseline without publishing:
    pages load the full list from /api/v1 and refetch it on `hello`."""

    def __init__(self, label, fetch, event, removed_event, publish, *, every=5.0, summary=None):
        self.label = label
        self.fetch = fetch
        self.event = event
        self.removed_event = removed_event
        self.publish = publish
        self.every = every
        self.summary = summary  # optional (event_name, fn(rows) -> payload)
        self._seen: dict[str, str] | None = None
        self._last_summary: str | None = None
        self._failing = False
        self.last_at = 0.0

    def reset(self):
        self._seen = None
        self._last_summary = None
        self.last_at = 0.0

    def poll(self):
        try:
            rows = self.fetch() or []
        except Exception as e:  # noqa: BLE001 - a keyed poller must never kill the sampler
            if not self._failing:
                log.warning(
                    "live stream: reading %s failed: %s: %s", self.label, type(e).__name__, str(e)[-300:]
                )
            self._failing = True
            return
        if self._failing:
            log.info("live stream: reading %s works again", self.label)
        self._failing = False
        now = {str(r["id"]): json.dumps(r, sort_keys=True, separators=(",", ":")) for r in rows}
        before, self._seen = self._seen, now
        sum_event, sum_payload, sum_json = None, None, None
        if self.summary is not None:
            sum_event, sum_fn = self.summary
            sum_payload = sum_fn(rows)
            sum_json = json.dumps(sum_payload, sort_keys=True, separators=(",", ":"))
        prev_summary, self._last_summary = self._last_summary, sum_json
        if before is None:
            return
        for r in rows:
            rid = str(r["id"])
            if before.get(rid) != now[rid]:
                self.publish(self.event, r)
        for gone in sorted(set(before) - set(now)):
            self.publish(self.removed_event, {"id": gone})
        if sum_event is not None and prev_summary != sum_json:
            self.publish(sum_event, sum_payload)


class StreamHub:
    def __init__(
        self,
        fetch,
        tracker,
        events_since=None,
        *,
        interval=1.0,
        online_secs=180,
        max_subscribers=12,
        ring=300,
        wall=time.time,
        mono=time.monotonic,
        events_every=5.0,
        metrics=None,
        metrics_every=10.0,
        devices=None,
        devices_every=5.0,
        attention=None,
        attention_every=5.0,
        attention_headline=None,
        network=None,
        network_every=5.0,
        services=None,
        services_every=5.0,
        alerts=None,
        alerts_every=5.0,
        jobs=None,
        jobs_every=1.0,  # a transfer's bar moves every second; jobs.list takes a few ms
        keyed=(),
    ):
        self.fetch = fetch  # () -> (clients, peers); raises on failure
        self.tracker = tracker
        self.events_since = events_since  # (cursor) -> (rows, cursor)
        self.metrics = metrics  # (host_id) -> payload; live host samples while watched
        self.metrics_every = metrics_every
        self.devices = devices  # () -> [device]; None: no device events
        self.devices_every = devices_every
        self.attention = attention  # () -> [attention item]; None: no attention events
        self.attention_every = attention_every
        self._devices_poller = (
            KeyedPoller("devices", devices, "device", "device_removed", self._publish, every=devices_every)
            if devices
            else None
        )
        self._attention_poller = (
            KeyedPoller(
                "attention",
                attention,
                "attention",
                "attention_removed",
                self._publish,
                every=attention_every,
                summary=("attention_headline", attention_headline) if attention_headline else None,
            )
            if attention
            else None
        )
        self._network_poller = (
            KeyedPoller("network", network, "network", "network_removed", self._publish, every=network_every)
            if network
            else None
        )
        self._services_poller = (
            KeyedPoller(
                "service checks", services, "service", "service_removed", self._publish, every=services_every
            )
            if services
            else None
        )
        self._alerts_poller = (
            KeyedPoller("alerts", alerts, "alerts", "alerts_removed", self._publish, every=alerts_every)
            if alerts
            else None
        )
        self._jobs_poller = (
            KeyedPoller("jobs", jobs, "job", "job_removed", self._publish, every=jobs_every) if jobs else None
        )
        self._pollers: list[KeyedPoller] = [
            p
            for p in (
                self._devices_poller,
                self._attention_poller,
                self._network_poller,
                self._services_poller,
                self._alerts_poller,
                self._jobs_poller,
            )
            if p is not None
        ]
        # More keyed records without a parameter each: (label, fetch, event, removed_event, every).
        for label, fetch_rows, event, removed, every in keyed:
            self._pollers.append(KeyedPoller(label, fetch_rows, event, removed, self._publish, every=every))
        self._last_metrics = 0.0
        self.interval = interval
        self.online_secs = online_secs
        self.max_subscribers = max_subscribers
        self.events_every = events_every
        self.wall, self.mono = wall, mono
        self.boot = format(int(wall()), "x")
        self._n = 0
        self._ring: deque[tuple[int, str]] = deque(maxlen=ring)  # (n, message) of non-rate events
        self._subs: list[Subscriber] = []
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self._state: dict[str, tuple[bool, int]] = {}  # name -> (online, last handshake)
        self._last: dict = {}  # latest rates payload + device states, for hello
        self._tunnel_up: bool | None = None
        self._cursor = None
        self._fresh = True  # next sample is a new baseline (first one, or after an idle spell)
        self._events_failing = False  # the event poll is failing (logged once per streak)
        self._metrics_failing: set[str] = set()  # hosts whose live metrics are failing (logged once)
        self._metrics_pending: set[str] = set()  # hosts with a sample running in a worker
        self._metrics_lock = threading.Lock()
        self._metrics_results: queue.Queue[tuple[str, dict | None, Exception | None]] = queue.Queue()
        self.samples = 0

    # ------------------------------------------------------------ subscribers
    def subscribe(self, last_event_id="", host="", owner="", per_owner=4):
        """A Subscriber, or None when too many streams are open (the client keeps polling).

        A laptop that slept leaves its old streams open on the server until TCP gives up; when
        the same session connects again, its oldest streams are closed to make room."""
        with self._lock:
            mine = [x for x in self._subs if owner and x.owner == owner]
            while mine and (len(mine) >= per_owner or len(self._subs) >= self.max_subscribers):
                old = mine.pop(0)
                old.closed = True
                self._subs.remove(old)
            if len(self._subs) >= self.max_subscribers:
                return None
            backlog = self._resume(last_event_id)
            backlog.append(sse(self._id(), "hello", self._hello()))
            sub = Subscriber(backlog, host=host, owner=owner)
            self._subs.append(sub)
            if host:
                self._last_metrics = 0.0
            if self._thread is None:
                self._thread = threading.Thread(target=self._run, name="opsdesk-stream", daemon=True)
                self._thread.start()
        self._wake.set()
        return sub

    def unsubscribe(self, sub):
        with self._lock:
            if sub in self._subs:
                self._subs.remove(sub)

    @property
    def subscribers(self):
        with self._lock:
            return len(self._subs)

    def _id(self, n=None):
        return "%s-%d" % (self.boot, self._n if n is None else n)

    def _resume(self, last_event_id):
        boot, _, n = (last_event_id or "").partition("-")
        if boot != self.boot or not n.isdigit():
            return []
        return [m for k, m in self._ring if k > int(n)]

    def _hello(self):
        hello = {"t": int(self.wall()), "tunnel": self._tunnel_up, **self._last}
        return hello

    # ------------------------------------------------------------ publishing
    def _publish(self, event, data, keep=True, host=""):
        with self._lock:
            self._n += 1
            msg = sse(self._id(), event, data)
            if keep:
                self._ring.append((self._n, msg))
            for sub in list(self._subs):
                if host and sub.host != host:
                    continue
                try:
                    sub.q.put_nowait(msg)
                except queue.Full:
                    sub.closed = True
                    self._subs.remove(sub)

    # ------------------------------------------------------------ sampling
    def sample_once(self):
        """Read the counters once and publish what changed. Raises when the read fails."""
        clients, peers = self.fetch()
        mono, now = self.mono(), self.wall()
        self.samples += 1
        if self._tunnel_up is False:
            log.warning("live stream: WireGuard counters readable again")
            self._publish("tunnel", {"up": True})
            self.poll_network()
        self._tunnel_up = True
        rates = self.tracker.update(peers, mono)
        by_key = {p["pubkey"]: p for p in peers}
        quiet, self._fresh = self._fresh, False
        devices, d, up_sum, down_sum, online_n = {}, {}, 0.0, 0.0, 0
        for c in clients:
            p = by_key.get(c["pubkey"])
            hs = int(p["handshake"]) if p else 0
            online = bool(c["enabled"] and hs and now - hs < self.online_secs)
            before = self._state.get(c["name"])
            if before is not None and not quiet:
                if online != before[0]:
                    self._publish("state", {"name": c["name"], "online": online, "handshake": hs})
                if hs > before[1]:
                    self._publish("handshake", {"name": c["name"], "handshake": hs})
            self._state[c["name"]] = (online, hs)
            devices[c["name"]] = {"online": online, "handshake": hs}
            if online:
                online_n += 1
                r = rates.get(c["pubkey"])
                if r:  # rx on the server is what the device sent
                    d[c["name"]] = [round(r[0], 1), round(r[1], 1)]
                    up_sum += r[0]
                    down_sum += r[1]
        tiles = {
            "up": round(up_sum, 1),
            "down": round(down_sum, 1),
            "online": online_n,
            "total": len(clients),
        }
        self._last = {"devices": devices, "rates": d, "tiles": tiles}
        self._publish("rates", {"t": int(now), "d": d, "tiles": tiles}, keep=False)

    def sample_failed(self, exc=None):
        """The WireGuard read failed: tell viewers once (and the journal once), and start over
        when it comes back. Retries every few seconds are not logged."""
        if self._tunnel_up is not False:
            if exc is not None:
                log.warning(
                    "live stream: reading WireGuard counters failed: %s: %s",
                    type(exc).__name__,
                    str(exc)[-300:],
                )
            self._tunnel_up = False
            self._publish("tunnel", {"up": False})
            self.poll_network()
        self._fresh = True
        self.tracker.reset()

    def poll_events_safely(self):
        """The event log is optional: a failure is logged once per failing streak, not every poll."""
        try:
            self._poll_events()
        except Exception as e:  # noqa: BLE001 - the live stream must not die with the event log
            if not self._events_failing:
                log.warning(
                    "live stream: reading activity events failed: %s: %s", type(e).__name__, str(e)[-300:]
                )
            self._events_failing = True
        else:
            self._events_failing = False

    def _poll_events(self):
        if not self.events_since:
            return
        rows, self._cursor = self.events_since(self._cursor)
        for r in rows:
            # decorated rows (core/timeline.py) carry label, kind, tone and device as well
            self._publish("activity", dict(r))

    def _metrics_worker(self, host_id):
        """Fetch one host's live sample off the sampler thread (never blocks rates)."""
        payload = None
        exc = None
        try:
            payload = self.metrics(host_id)
        except Exception as e:  # noqa: BLE001 - a host sample never kills the stream
            exc = e
        with self._metrics_lock:
            self._metrics_pending.discard(host_id)
        with self._lock:
            watched = any(s.host == host_id for s in self._subs)
        if watched:
            self._metrics_results.put((host_id, payload, exc))

    def _schedule_metrics(self, now):
        if not self.metrics or now - self._last_metrics < self.metrics_every:
            return
        with self._lock:
            hosts = {s.host for s in self._subs if s.host}
        if not hosts:
            return
        self._last_metrics = now
        with self._metrics_lock:
            todo = [h for h in hosts if h not in self._metrics_pending]
            self._metrics_pending.update(todo)
        for host_id in todo:
            threading.Thread(
                target=self._metrics_worker, args=(host_id,), name="opsdesk-metrics", daemon=True
            ).start()

    def _collect_metrics_results(self):
        while True:
            try:
                host_id, payload, exc = self._metrics_results.get_nowait()
            except queue.Empty:
                return
            if exc is not None:
                if host_id not in self._metrics_failing:  # once per streak, not every round
                    self._metrics_failing.add(host_id)
                    log.warning("live stream: metrics for %s failed: %s", host_id, str(exc)[-200:])
                continue
            if host_id in self._metrics_failing:
                self._metrics_failing.discard(host_id)
                log.info("live stream: metrics for %s work again", host_id)
            if payload:
                self._publish("metrics", {"host": host_id, "payload": payload}, keep=False, host=host_id)

    def poll_network(self):
        """Re-read the network record now (the tunnel just flipped): the header and the Network
        page follow the same record, not a second source of WireGuard state."""
        if self._network_poller is not None:
            self._network_poller.last_at = self.mono()
            self._network_poller.poll()

    def poll_due(self, pollers, now):
        for i, poller in enumerate(pollers):
            if poller is not None and now - poller.last_at >= poller.every:
                first = poller.last_at == 0.0
                # Spread initial 5 s+ pollers across subsequent ticks so they do not spike in lockstep.
                if first and poller.every >= 5.0:
                    poller.last_at = now - ((i * 0.5) % poller.every)
                else:
                    poller.last_at = now
                poller.poll()

    def _run(self):
        """The sampler thread. Each round handles its own failures; anything else is a bug that must not
        leave every page without live data until a restart: log it and carry on after a pause."""
        while True:
            try:
                self._loop()
            except Exception:  # noqa: BLE001 - the thread boundary
                log.exception("live stream: the sampler stopped unexpectedly; starting it again")
                self._fresh = True
                time.sleep(max(self.interval, 5.0))

    def _loop(self):
        last_events = 0.0
        while True:
            self._wake.wait()
            empty = False
            with self._lock:
                if not self._subs:
                    self._wake.clear()
                    self._fresh = True  # the gap would make a bogus rate: start over on the next viewer
                    self._cursor = None
                    for poller in self._pollers:
                        poller.reset()
                    self.tracker.reset()
                    empty = True
            if empty:
                self._collect_metrics_results()
                continue
            started = self.mono()
            try:
                self.sample_once()
            except Exception as e:  # noqa: BLE001 - the sampler must survive any helper failure
                self.sample_failed(e)
                # Service checks and the network record do not depend on the counters: keep them live.
                self.poll_due((self._network_poller, self._services_poller), started)
                time.sleep(max(self.interval, 5.0))
                continue
            self._schedule_metrics(started)
            self._collect_metrics_results()
            if self.events_since and started - last_events >= self.events_every:
                last_events = started
                self.poll_events_safely()
            self.poll_due(self._pollers, started)
            time.sleep(max(0.0, self.interval - (self.mono() - started)))
