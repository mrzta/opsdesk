// The sign-in routes of the web pages (/login, /login/2fa, /setup and the passkey pair), asked for data.
// The server runs every rule; nothing is checked or decided here.
import type { PasskeyCredential } from "../../../src/passkey";

export type Answer = {
  ok: boolean;
  csrf?: string;
  next?: string;
  error?: string | { code: string; message: string };
  publicKey?: Record<string, unknown>;
  /** First setup: the link's code is good. */
  valid?: boolean;
  /** The form's token had expired; nothing was tried. */
  stale?: boolean;
  /** Sign-in: there is no account yet, a passkey works here, or the address where it does. */
  no_admin?: boolean;
  /** This is the first device of a new server: it needs no setup link. */
  setup_ready?: boolean;
  passkeys?: boolean;
  passkeys_at?: string;
};

/** A server from before these screens answers with its pages instead. */
export class OldServer extends Error {}

/** The screen was open so long that its token and cookie expired: nothing was tried, a fresh token is needed. */
export class Stale extends Error {
  constructor() {
    super("This sign-in page is out of date. Try again.");
  }
}

export async function ask(path: string, csrf = "", form?: Record<string, string>, json?: unknown): Promise<Answer> {
  const headers: Record<string, string> = { Accept: "application/json" };
  const init: RequestInit = { credentials: "same-origin", redirect: "manual", headers };
  if (form || json !== undefined) {
    init.method = "POST";
    headers["X-CSRF-Token"] = csrf;
    if (form) init.body = new URLSearchParams(form);
    else {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(json);
    }
  }
  // A sign-in that hangs would keep its button waiting for ever.
  const stop = new AbortController();
  const timer = setTimeout(() => stop.abort(), 45_000);
  init.signal = stop.signal;
  const r = await fetch(path, init)
    .catch(() => {
      throw new Error(stop.signal.aborted ? "The server took too long to answer. Try again." : "The server did not answer. Is the VPN on?");
    })
    .finally(() => clearTimeout(timer));
  // The server only redirects these requests when it is used at another address (its name, not this IP).
  if (r.type === "opaqueredirect") throw new Error("This server is used at another address. Change the server address in the app.");
  const body = (await r.json().catch(() => null)) as Answer | null;
  if (body?.stale) throw new Stale();
  if (body) return body;
  if (r.ok) throw new OldServer();
  if (r.status === 400) throw new Stale();
  if (r.status === 429) throw new Error("Too many tries. Wait a minute, then try again.");
  throw new Error(r.status >= 500 ? "The server ran into a problem. Try again in a moment." : "The server refused this. Try again, or reload the app.");
}

export function said(a: Answer): string {
  return typeof a.error === "string" ? a.error : (a.error?.message ?? "");
}

export const passkeyOptions = (csrf: string) => ask("/login/passkey/options", csrf, undefined, {});
export const passkeySignIn = (csrf: string, credential: PasskeyCredential) => ask("/login/passkey", csrf, undefined, { credential });

/** The code in the one-time setup link, or what was typed when it is not a link. */
export function setupToken(pasted: string): string {
  const text = pasted.trim();
  const found = /[?&]token=([^&#\s]+)/.exec(text);
  if (!found) return text;
  try {
    return decodeURIComponent(found[1]);
  } catch {
    return found[1];
  }
}
