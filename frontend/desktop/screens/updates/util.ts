// Pure helpers of the Updates screen.
import { loadDeviceJobs } from "../../../src/device-store";
import { BASE } from "../../../src/router";
import { load } from "../../../src/store";
import type { OvServer } from "../../../src/views/updates/overview-types";
import { onPhone } from "../../bridge";
import { closeItem, openItem } from "../apps/phone";

export const ACTIVE_INSTALL = ["searching", "downloading", "installing"];

export function count(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** Higher needs you sooner. */
export function urgency(s: OvServer): number {
  if (s.unresolved_failure) return 6;
  if ((s.pending.security ?? 0) > 0) return 5;
  if (s.restart.required) return 4;
  if (s.checked && !s.ok && !s.offline) return 3;
  if ((s.pending.total ?? 0) > 0) return 2;
  if (!s.checked || !s.supported) return 1;
  return 0;
}

export function stateOf(s: OvServer): { text: string; tone: "good" | "warn" | "bad" | "idle" } {
  if (s.offline) return { text: "Switched off", tone: "idle" };
  if (s.install && ACTIVE_INSTALL.includes(s.install.state)) return { text: "Installing", tone: "warn" };
  if (s.restart.restarting) return { text: "Restarting", tone: "warn" };
  if (!s.supported) return { text: "No support", tone: "warn" };
  if (s.is_windows && s.windows_sent === false) return { text: "Update the app", tone: "warn" };
  if (s.unresolved_failure) return { text: "Last run failed", tone: "bad" };
  if (!s.checked) return { text: "Not checked", tone: "idle" };
  if (s.gone) return { text: "Deleted in Proxmox", tone: "bad" };
  if (!s.ok) return { text: "Check failed", tone: "bad" };
  if (s.pending.security) return { text: `${s.pending.security} security`, tone: "bad" };
  if (s.restart.required) return { text: "Restart needed", tone: "warn" };
  if (s.pending.total) return { text: `${s.pending.total} waiting`, tone: "warn" };
  return { text: "Up to date", tone: "good" };
}

/** Change the address without adding a step to Back for every row passed with the arrows.
 * On a phone a machine covers the list, so there it is a step and Back returns to the list. */
export function show(path: string) {
  if (onPhone()) {
    const inMachine = new URLSearchParams(location.search).has("server");
    if (path === "/updates" && inMachine) return closeItem(path);
    if (path !== "/updates" && !inMachine) return openItem(path, "/updates");
  }
  history.replaceState(history.state, "", BASE + path);
  dispatchEvent(new PopStateEvent("popstate"));
}

export const serverPath = (id: string, manage = false) => `/updates?server=${encodeURIComponent(id)}${manage ? "&manage=1" : ""}`;

export async function refreshStores() {
  await Promise.all([load(), loadDeviceJobs()]);
  dispatchEvent(new CustomEvent("up:changed"));
}

export function safeLink(url: string, cve: string): string {
  return /^https:\/\//i.test(url || "") ? url : `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`;
}

/** Arrows, Home and End move between the rows of a list; the row's own button handles Enter. */
export function moveRows(e: KeyboardEvent) {
  if (!["ArrowUp", "ArrowDown", "Home", "End"].includes(e.key)) return;
  const rows = [...(e.currentTarget as HTMLElement).querySelectorAll<HTMLElement>("[data-row]")];
  if (!rows.length) return;
  e.preventDefault();
  const i = rows.indexOf(document.activeElement as HTMLElement);
  const step = e.key === "ArrowDown" ? 1 : -1;
  const next = e.key === "Home" ? 0 : e.key === "End" ? rows.length - 1 : Math.max(0, Math.min(rows.length - 1, i + step));
  rows[next].focus();
  if (rows[next].dataset.follow !== undefined) rows[next].click();
}
