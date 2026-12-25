/** The list of outstanding security holes: megabytes, so it is fetched once and then only when it changed. */
import { read } from "./api";
import type { CvesResult } from "./views/updates/cves";

let sharedResult: CvesResult | null = null;
let sharedAt = 0;
let sharedPromise: Promise<CvesResult> | null = null;

/** What was loaded last, to show at once. */
export const lastCves = () => sharedResult;

export async function loadCves(force = false): Promise<CvesResult> {
  if (!force && sharedResult && Date.now() - sharedAt < 30_000) return sharedResult;
  if (!force && sharedPromise) return sharedPromise;
  const have = sharedResult;
  sharedPromise = read<CvesResult & { unchanged?: boolean }>("security.cves", { since: have?.generated_at ?? 0 }).then(
    (got) => {
      const r = got.unchanged && have ? have : got; // megabytes long, so the same list is not sent twice
      sharedResult = r;
      sharedAt = Date.now();
      sharedPromise = null;
      return r;
    },
    (e) => {
      sharedPromise = null;
      throw e;
    },
  );
  return sharedPromise;
}
