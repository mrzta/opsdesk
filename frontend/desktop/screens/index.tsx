// The app's own screens, by address. A path that is not here shows the page shared with the web interface (page.tsx).
import type { ComponentType } from "preact";
import { page } from "../../src/lazy";
import "./proxmox/phone-proxmox.css";

type Props = { path: string };
type Screen = ComponentType<Props>;
const History = page<Props>(() => import("./history").then((m) => m.Screen));
const Network = page<Props>(() => import("./network").then((m) => m.Screen));
const Settings = page<Props>(() => import("./settings").then((m) => m.Screen));
const Add = page<Props>(() => import("./add").then((m) => m.Screen));
const Apps = page<Props>(() => import("./apps").then((m) => m.Screen));
const Updates = page<Props>(() => import("./updates").then((m) => m.Screen));
const Security = page<Props>(() => import("./security").then((m) => m.Screen));
const Domains = page<Props>(() => import("./domains").then((m) => m.Screen));
const Devices = page<Props>(() => import("./devices").then((m) => m.Screen));
const Alert = page<Props>(() => import("./alert").then((m) => m.Screen));
const Ask = page<Props>(() => import("./ask").then((m) => m.Screen));
const HomeMap = page<Props>(() => import("./homemap").then((m) => m.Screen));
const Stacks = page<Props>(() => import("./stacks").then((m) => m.Screen));
const Proxmox = page<Props>(() => import("../../src/views/proxmox").then((m) => m.Screen));
const OneThing = page<Props>(() => import("./one").then((m) => m.Screen));

const SCREENS: [RegExp, Screen][] = [
  [/^\/activity$/, History],
  [/^\/activity\/logs$/, History],
  [/^\/add$/, Add],
  [/^\/needs(\/[^/]+)?$/, OneThing],
  [/^\/devices$/, Devices],
  [/^\/devices\/map$/, HomeMap],
  [/^\/devices\/proxmox(\/.*)?$/, Proxmox],
  [/^\/ask(\/[^/]*)?$/, Ask],
  [/^\/stacks(\/[^/]*)?$/, Stacks],
  [/^\/alerts\/.+$/, Alert],
  [/^\/apps(\/(checks|containers|stacks|registries)(\/.*)?)?$/, Apps],
  [/^\/network(\/vpn(\/(server|exits|lan))?)?$/, Network],
  [/^\/network\/(dns|domains)(\/.*)?$/, Domains],
  [/^\/(settings\/security(\/.*)?|updates\/security(\/.+)?)$/, Security],
  [/^\/updates(\/(schedule|history))?$/, Updates],
  [/^\/settings(\/(alerts|colours|healing|certificate|integrations|version|device-rules|web-interface))?$/, Settings],
];

export const screenFor = (path: string): Screen | undefined => SCREENS.find(([at]) => at.test(path))?.[1];
