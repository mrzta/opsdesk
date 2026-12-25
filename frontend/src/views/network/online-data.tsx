// Online public-access data types and saved-site helpers.

export type OnlineDomain = { zone: string; certificate: boolean };
export type OnlineHost = { id: string; name: string; here: boolean; online: boolean };
export type SiteState = "off" | "up" | "down" | "unknown";
export type OnlineSite = {
  id: string;
  name: string;
  zone: string;
  url: string;
  host_id: string;
  host: string;
  app: string;
  scheme: "http" | "https";
  address: string;
  port: number;
  insecure: boolean;
  access: "signin" | "everyone";
  on: boolean;
  state: SiteState;
  detail: string;
};
export type Refused = { at: number; ip: string; site: string; why: string };
export type OnlineViewData = {
  enabled: boolean;
  ready: boolean;
  problems: string[];
  port: number;
  server: string;
  domains: OnlineDomain[];
  hosts: OnlineHost[];
  sites: OnlineSite[];
  visitors_today: number;
  refused_today: number;
  refused: Refused[];
};
export type OnlineApp = {
  name: string;
  app: string;
  address: string;
  port: number;
  scheme: "http" | "https";
  insecure: boolean;
  reachable: boolean;
  note: string;
  suggested_name: string;
};
export type OnlineTestResult = { ok: boolean; detail: string; scheme: "http" | "https"; insecure: boolean };
export type OnlineSaveResult = { id: string; url: string; warnings: string[] };
export type OnlineSwitchResult = { enabled: boolean; warnings: string[] };
export type WarningsOnly = { warnings?: string[] };

export const OTHER = "other"; // not a managed server: a NAS, a camera, a VM
export const keyOf = (a: { app: string; port: number }) => `app:${a.app}:${a.port}`;
/** What `online.save` wants for a site as it is now. */
export const asSaved = (s: OnlineSite, on: boolean) => ({
  id: s.id, name: s.name, zone: s.zone, host_id: s.host_id, app: s.app, port: s.port, scheme: s.scheme,
  insecure: s.insecure, access: s.access, on, address: s.host_id === OTHER ? s.host : "",
});
/** `192.168.1.20:5000` or a pasted link, taken apart. */
export function parts(text: string): { address: string; port: string; scheme: "" | "http" | "https" } {
  const m = /^\s*(?:(https?):\/\/)?([^/:\s]*)(?::(\d*))?/i.exec(text);
  const scheme = (m?.[1]?.toLowerCase() ?? "") as "" | "http" | "https";
  return { address: m?.[2] ?? "", port: m?.[3] || (scheme === "https" ? "443" : scheme === "http" ? "80" : ""), scheme };
}
export type FirstApp = { host_id: string; port: number };

export function withTimeout<T>(p: Promise<T>, ms: number, message: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(message)), ms);
    p.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error) => {
        clearTimeout(timer);
        reject(error);
      },
    );
  });
}

export function siteStatus(s: OnlineSite): { label: string; tone: "ok" | "bad" | "idle" } {
  if (s.state === "up") return { label: "Online", tone: "ok" };
  if (s.state === "down") return { label: "Not answering", tone: "bad" };
  if (s.state === "unknown") return { label: "Checking", tone: "idle" };
  return { label: "Offline", tone: "idle" };
}

