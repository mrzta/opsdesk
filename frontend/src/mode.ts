// Daily or Admin mode: Daily shows the tiles and anything wrong; Admin also opens the maintenance
// tools and the full findings list. Remembered in this browser.
import { useEffect, useState } from "preact/hooks";

export type Mode = "daily" | "admin";
const KEY = "opsdesk.mode";
const listeners = new Set<(m: Mode) => void>();

function stored(): Mode {
  try {
    return localStorage.getItem(KEY) === "admin" ? "admin" : "daily";
  } catch {
    return "daily";
  }
}

let current: Mode = stored();
// The styles hide admin-only panels by this attribute.
document.documentElement.dataset.mode = current;

export function setMode(m: Mode) {
  current = m;
  document.documentElement.dataset.mode = m;
  try {
    localStorage.setItem(KEY, m);
  } catch {
    // private mode: the choice just lasts for this page
  }
  listeners.forEach((l) => l(m));
}

export function useMode(): [Mode, (m: Mode) => void] {
  const [m, setM] = useState<Mode>(current);
  useEffect(() => {
    listeners.add(setM);
    return () => void listeners.delete(setM);
  }, []);
  return [m, setMode];
}
