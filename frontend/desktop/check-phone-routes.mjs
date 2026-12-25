export const STATIC_PHONE_ROUTES = [
  ["home", "#/"],
  ["devices", "#/devices"],
  ["devices-map", "#/devices/map"],
  ["proxmox", "#/devices/proxmox"],
  ["add", "#/add"],
  ["ask", "#/ask"],
  ["needs", "#/needs"],
  ["stacks", "#/stacks"],
  ["alerts", "#/alerts/example"],
  ["docker", "#/apps"],
  ["docker-containers", "#/apps/containers"],
  ["docker-stacks", "#/apps/stacks"],
  ["docker-registries", "#/apps/registries"],
  ["docker-made", "#/apps/made"],
  ["updates", "#/updates"],
  ["updates-schedule", "#/updates/schedule"],
  ["updates-history", "#/updates/history"],
  ["security", "#/updates/security"],
  ["network", "#/network"],
  ["network-vpn", "#/network/vpn"],
  ["network-vpn-server", "#/network/vpn/server"],
  ["network-vpn-exits", "#/network/vpn/exits"],
  ["network-vpn-lan", "#/network/vpn/lan"],
  ["network-dns", "#/network/dns"],
  ["network-domains", "#/network/domains"],
  ["network-domains-online", "#/network/domains/online"],
  ["files", "#/files"],
  ["backups", "#/backups"],
  ["backups-places", "#/backups/places"],
  ["backups-history", "#/backups/history"],
  ["passwords", "#/passwords"],
  ["activity", "#/activity"],
  ["settings", "#/settings"],
  ["settings-alerts", "#/settings/alerts"],
  ["settings-colours", "#/settings/colours"],
  ["settings-healing", "#/settings/healing"],
  ["settings-certificate", "#/settings/certificate"],
  ["settings-integrations", "#/settings/integrations"],
  ["settings-version", "#/settings/version"],
  ["settings-device-rules", "#/settings/device-rules"],
  ["settings-web-interface", "#/settings/web-interface"],
  ["settings-security", "#/settings/security"],
];

export function phoneRoutes(devices = []) {
  const scenes = [...STATIC_PHONE_ROUTES];
  for (const device of devices) {
    const id = encodeURIComponent(String(device.id));
    scenes.push([`device-${device.id}`, `#/m/${id}`]);
    scenes.push([`device-page-${device.id}`, `#/devices/${id}`]);
  }
  return scenes;
}
