// What the website, the Windows app, the + menu and search all say about the two kinds of domain:
// the words, the four things "Add" offers, the list's two groups and the clash check. No drawing here.
import type { Device, DnsRecord, Tone } from "../../../types";
import { DAY, autoSource, zoneState, type CfProblem, type CfZone, type DomainInfo } from "./data";

export type Kind = "private" | "public";
export const KIND: Record<Kind, { title: string; says: string; make: string }> = {
  private: { title: "Private", says: "Only devices on your VPN can open these names.", make: "Make a private domain" },
  public: { title: "Public", says: "Everyone on the internet can look these up.", make: "Connect a public domain" },
};

export type Choice = "name" | "record" | "online" | "domain";
export const CHOICES: { id: Choice; title: string; says: string; needs?: Kind }[] = [
  { id: "name", title: "Give a machine or service a private name", says: "For example nas.int.example.com. Works on your VPN only.", needs: "private" },
  { id: "record", title: "Add a public DNS record", says: "For a website, mail, or a check another service asks for.", needs: "public" },
  { id: "online", title: "Put an app on the internet", says: "People open it without the VPN." },
  { id: "domain", title: "Add another domain", says: "A private one for your VPN, or a public one you have at Cloudflare." },
];

export const PARTS_OF: Record<Kind, string[]> = {
  private: ["names", "certificate", "settings"],
  public: ["records", "changes", "online"],
};
const ALIASES: Record<string, string> = {
  "public-records": "records",
  public: "records",
  "internal-names": "names",
  internal: "names",
  cert: "certificate",
};
export const partName = (tab: string) => ALIASES[tab] || tab;
export const kindOfPart = (part: string): Kind | "" =>
  PARTS_OF.private.includes(part) ? "private" : PARTS_OF.public.includes(part) ? "public" : "";

export const clean = (name: string) => name.trim().toLowerCase().replace(/\.$/, "");
export const domainHref = (name: string, part: string) => `/app/network/domains/${encodeURIComponent(name)}/${part}`;
const within = (name: string, zone: string) => name === zone || name.endsWith(`.${zone}`);

/** The public domain a private one lies under, or "". The same name is not "under". */
export function liesUnder(name: string, publicNames: string[]): string {
  return publicNames.filter((z) => z !== name && name.endsWith(`.${z}`)).sort((a, b) => b.length - a.length)[0] ?? "";
}

/** A part of one of your public domains that is still free to be a private domain. */
export function suggestPrivate(publicNames: string[], privateNames: string[]): string {
  for (const z of publicNames) {
    const name = `int.${z}`;
    if (!privateNames.includes(name) && !publicNames.includes(name)) return name;
  }
  return "";
}

/** A private domain with the very name of a public one hides the public records from VPN devices. */
export function clash(name: string, publicNames: string[]): { warning: string; instead: string } | null {
  const n = clean(name);
  if (!publicNames.includes(n)) return null;
  const instead = `int.${n}`;
  return {
    warning: `Devices on your VPN would then stop seeing the public records of ${n}. Choose a part of it instead, such as ${instead}.`,
    instead,
  };
}

/** A saved key can already change this name, so none has to be pasted. */
export function keyCovers(name: string, zones: CfZone[]): boolean {
  const n = clean(name);
  return zones.some((z) => within(n, z.name) && z.can_edit !== false && z.keys.length > 0);
}

export type Row = { name: string; kind: Kind; says: string; tone: Tone; under: string };

function shortDate(epoch: number): string {
  const d = new Date(epoch * 1000);
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const year = d.getFullYear() !== new Date().getFullYear() ? ` ${d.getFullYear()}` : "";
  return `${d.getDate()} ${months[d.getMonth()]}${year}`;
}
const count = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;

export function privateRow(d: DomainInfo, publicNames: string[], enabled: boolean, ready: boolean, names = d.names): Row {
  let tone: Tone = "idle";
  let cert = "no certificate";
  const left = d.not_after_epoch ? d.not_after_epoch - Date.now() / 1000 : 0;
  if (d.present && !d.self_signed) {
    if (left < 0) [tone, cert] = ["bad", "certificate expired"];
    else if (left < 21 * DAY) [tone, cert] = ["warn", `certificate ends in ${count(Math.ceil(left / DAY), "day")}`];
    else cert = d.not_after_epoch ? `certificate until ${shortDate(d.not_after_epoch)}` : "certificate";
  } else if (d.last_renew.ok === false) [tone, cert] = ["bad", "certificate failed"];
  let says = `${count(names, "name")}, ${cert}`;
  if (!enabled) [tone, says] = ["warn", `Turned off, ${says}`];
  else if (!ready) [tone, says] = ["warn", `Not answering, ${says}`];
  return { name: d.zone, kind: "private", says, tone, under: liesUnder(d.zone, publicNames) };
}

export function publicRow(z: CfZone, records: number | undefined, problems: CfProblem[]): Row {
  const st = zoneState(z);
  const problem = problems.find((p) => z.keys.includes(p.key));
  const says = problem ? problem.message : records === undefined ? st.label : `${st.label}, ${count(records, "record")}`;
  return { name: z.name, kind: "public", says, tone: problem ? "warn" : st.tone === "ok" ? "idle" : st.tone, under: "" };
}

/** What a typed target is saved as: an address, or else another name. */
export const recordType = (answer: string) => (answer.includes(":") ? "AAAA" : /^[\d.]+$/.test(answer) ? "A" : "CNAME");

/** The address a machine can be named at: its VPN address, else its own when that is a number. */
export function machineAddress(d: Device): string {
  const value = (d.vpn?.ip || d.address || "").split("/")[0].trim();
  return /^[\d.]+$/.test(value) || /^[0-9a-f]*:[0-9a-f:]+$/i.test(value) ? value : "";
}
export const machineAt = (answer: string, devices: Device[]) => devices.find((d) => machineAddress(d) === answer)?.name ?? "";

export function madeBy(r: DnsRecord, devices: Device[]): { who: string; why: string } {
  if (r.source === "manual") return { who: "You", why: "" };
  const why = autoSource(r, devices);
  return { who: "OpsDesk, by itself", why: why === "Made by OpsDesk" ? "" : why };
}
