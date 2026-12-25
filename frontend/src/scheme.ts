// Colour schemes: one list in schemes.json, the CSS generated from it, and the current choice.
// The signed-in preference is stored on the server; localStorage keeps the last one for the
// first paint and for the sign-in pages.
import { read, call } from "./api";
import data from "./schemes.json";

export type SchemeColours = {
  background: string;
  surface: string;
  raised: string;
  line: string;
  text: string;
  soft: string;
  accent: string;
  button: string;
  button_text: string;
  good: string;
  warning: string;
  bad: string;
};

export type Scheme = { id: string; name: string; colours: SchemeColours };

export const SCHEMES: Scheme[] = data.schemes;
export const DEFAULT_SCHEME = data.default;
export const SCHEME_KEY = "opsdesk.scheme";

export function isScheme(id: string): boolean {
  return SCHEMES.some((s) => s.id === id);
}

export function schemeOf(id: string): Scheme {
  return SCHEMES.find((s) => s.id === id) ?? SCHEMES.find((s) => s.id === DEFAULT_SCHEME)!;
}

export function currentScheme(): string {
  const id = document.documentElement.dataset.scheme || "";
  return isScheme(id) ? id : DEFAULT_SCHEME;
}

/** Apply a scheme now: the data attribute, the browser colour, and this browser's last choice. */
export function applyScheme(id: string) {
  const chosen = isScheme(id) ? id : DEFAULT_SCHEME;
  document.documentElement.dataset.scheme = chosen;
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute("content", schemeOf(chosen).colours.background);
  try {
    localStorage.setItem(SCHEME_KEY, chosen);
  } catch {
    // private mode: the choice lasts for this page
  }
  dispatchEvent(new CustomEvent("opsdesk-scheme", { detail: chosen }));
}

export function onSchemeChange(fn: (id: string) => void): () => void {
  const handler = (e: Event) => fn((e as CustomEvent<string>).detail || currentScheme());
  addEventListener("opsdesk-scheme", handler);
  return () => removeEventListener("opsdesk-scheme", handler);
}

/** Read the signed-in person's saved scheme. An older server or a failure keeps the local choice. */
export async function loadServerScheme(): Promise<void> {
  try {
    const r = await read<{ scheme: string }>("settings.scheme");
    if (isScheme(r.scheme)) applyScheme(r.scheme);
  } catch (e) {
    console.warn("[opsdesk] colour scheme could not be read from the server", e);
  }
}

/** Save the choice for the signed-in person; resolves to the scheme the server kept. */
export async function saveScheme(id: string): Promise<string> {
  const r = await call<{ scheme: string }>("settings.set_scheme", { scheme: id }, true);
  return isScheme(r.scheme) ? r.scheme : DEFAULT_SCHEME;
}
