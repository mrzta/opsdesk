// What an app looks like on its tile: the icon that was chosen, one that fits its name, or its first letter.
import { Activity, Bell, BookOpen, Calendar, Camera, Clapperboard, Cloud, Code, Database, Download, FileText, Gamepad2, GitBranch, Globe, HardDrive, House, Image, KeyRound, Mail, Music, Router, Server, ShieldCheck, Tv } from "lucide-preact";

export const APP_ICONS = {
  image: Image, film: Clapperboard, tv: Tv, music: Music, book: BookOpen, file: FileText, cloud: Cloud, download: Download,
  house: House, camera: Camera, key: KeyRound, shield: ShieldCheck, mail: Mail, calendar: Calendar, bell: Bell, chart: Activity,
  git: GitBranch, code: Code, database: Database, disk: HardDrive, server: Server, router: Router, game: Gamepad2, globe: Globe,
} as const;
type Icon = keyof typeof APP_ICONS;

const FITS: [RegExp, Icon][] = [
  [/immich|photo|piwigo|pigallery/, "image"],
  [/jellyfin|plex|emby|movie|radarr|film/, "film"],
  [/sonarr|tv|tube|stream/, "tv"],
  [/navidrome|music|lidarr|audio/, "music"],
  [/book|calibre|kavita|komga|readarr|wiki/, "book"],
  [/paper|docs?\b|note|office|pdf/, "file"],
  [/nextcloud|cloud|seafile|syncthing/, "cloud"],
  [/torrent|sabnzbd|nzb|download|prowlarr|jdownloader/, "download"],
  [/home ?assistant|hass|homebridge|domotic|zigbee/, "house"],
  [/frigate|camera|cctv|nvr/, "camera"],
  [/vault|warden|pass|authelia|authentik|keycloak/, "key"],
  [/adguard|pi-?hole|firewall|pfsense|opnsense|wazuh/, "shield"],
  [/mail|postfix|roundcube/, "mail"],
  [/calendar|cal\b/, "calendar"],
  [/ntfy|gotify|notif/, "bell"],
  [/grafana|prometheus|uptime|netdata|beszel|monitor|stat|dashboard/, "chart"],
  [/gitea|forgejo|gitlab|\bgit/, "git"],
  [/code|jenkins|drone|n8n/, "code"],
  [/sql|postgres|mongo|redis|adminer|database/, "database"],
  [/minio|garage|s3|nas|storage|truenas|backup/, "disk"],
  [/proxmox|portainer|dockge|server|docker/, "server"],
  [/router|unifi|omada|openwrt|switch/, "router"],
  [/game|minecraft|steam/, "game"],
];

export const iconFor = (name: string): Icon | "" => FITS.find(([re]) => re.test(name.toLowerCase()))?.[1] ?? "";

export function AppIcon({ icon, name, size = 24 }: { icon: string; name: string; size?: number }) {
  const I = APP_ICONS[(icon || iconFor(name)) as Icon];
  return <span class="app-ic" aria-hidden="true">{I ? <I size={size} strokeWidth={1.75} /> : <b>{(name[0] ?? "?").toUpperCase()}</b>}</span>;
}
