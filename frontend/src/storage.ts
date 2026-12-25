// localStorage that never throws: a browser may refuse it (private windows, blocked site data).
export function saved(key: string): string {
  try {
    return localStorage.getItem(key) ?? "";
  } catch {
    return "";
  }
}

/** Remember a value; an empty one forgets it. */
export function save(key: string, value: string) {
  try {
    if (value) localStorage.setItem(key, value);
    else localStorage.removeItem(key);
  } catch {
    // not remembered, and nothing depends on it
  }
}
