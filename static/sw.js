// OpsDesk's service worker: shows alerts sent to this device, does what a button on one says, and opens
// the right page when one is tapped. It caches nothing and never touches the app's own requests.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

const ROOM = (self.Notification && self.Notification.maxActions) || 2;

function show(d, quiet) {
  const links = (Array.isArray(d.links) ? d.links : []).slice(0, ROOM);
  return self.registration.showNotification(d.title || "OpsDesk", {
    body: d.body || "Open OpsDesk to see what happened.",
    tag: d.tag || undefined,
    renotify: !!d.tag && !quiet,
    silent: quiet || undefined,
    icon: "/static/icon-192.png",
    badge: "/static/badge-96.png",
    data: d,
    actions: links.map((l, i) => ({ action: String(i), title: l.label })),
  });
}

self.addEventListener("push", (e) => {
  let d = {};
  try {
    d = e.data.json();
  } catch {
    // shown without details: a browser stops the subscription of a page that shows nothing
  }
  e.waitUntil(show(d, !!d.quiet));
});

// Harmless buttons (Snooze, Acknowledge) work from the notification itself. The link is signed for that
// one thing. The answer takes the alert's place, and when OpsDesk can't be reached its buttons stay.
async function quick(link, d) {
  try {
    const r = await fetch(link.url, { method: "POST", headers: { Accept: "application/json" }, signal: AbortSignal.timeout(15000) });
    const said = await r.json();
    await show({ ...d, body: said.message, links: said.ok ? [] : d.links }, true);
  } catch {
    await show({ ...d, body: `OpsDesk could not be reached, so nothing was done. Is the VPN on?\n${d.body || ""}` }, true);
  }
}

async function open(to) {
  const mine = to.origin === self.location.origin;
  for (const c of mine ? await self.clients.matchAll({ type: "window" }) : []) {
    try {
      await c.focus();
      await c.navigate(to.href);
      return;
    } catch {
      // not ours to steer: open a new one
    }
  }
  await self.clients.openWindow(to.href);
}

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  const d = e.notification.data || {};
  const link = e.action ? (d.links || [])[+e.action] : null;
  const to = new URL((link && link.url) || d.url || "/app", self.location.origin);
  e.waitUntil(link && link.quick && to.origin === self.location.origin ? quick(link, d) : open(to));
});
