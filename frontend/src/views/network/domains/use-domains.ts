// What the Domains page and its "Add" window read. Loaded when opened and after a change, never polled.
import { useCallback, useEffect, useState } from "preact/hooks";
import { read } from "../../../api";
import { loadNetwork } from "../../../store";
import { errMessage } from "../common";
import type { OnlineSite, OnlineViewData } from "../online-data";
import type { CfKey, CfProblem, CfZone, DomainInfo, DomainsList } from "./data";

const CHANGED = "opsdesk:domains";
const RECHECK = "opsdesk:domains-recheck";

/** "Check again": the records on screen are read from Cloudflare too, not from the server's cache. */
export function useCheckAgain(load: (fresh: boolean) => unknown) {
  useEffect(() => {
    const on = () => void load(true);
    addEventListener(RECHECK, on);
    return () => removeEventListener(RECHECK, on);
  }, [load]);
}

/** Say that domains, names or keys are different now, so open pages read them again. */
export function domainsChanged() {
  dispatchEvent(new Event(CHANGED));
  void loadNetwork();
}

export function useDomainsChanged(load: () => unknown) {
  useEffect(() => {
    const on = () => void load();
    addEventListener(CHANGED, on);
    return () => removeEventListener(CHANGED, on);
  }, [load]);
}

export function useDomains() {
  // How many records each public domain had when its records were last read here.
  const [counts, setCounts] = useState<Record<string, number>>({});
  const counted = useCallback((zone: string, n: number) => setCounts((c) => (c[zone] === n ? c : { ...c, [zone]: n })), []);
  const [domains, setDomains] = useState<DomainInfo[] | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [zones, setZones] = useState<CfZone[] | null>(null);
  const [problems, setProblems] = useState<CfProblem[]>([]);
  const [keys, setKeys] = useState<CfKey[] | null>(null);
  const [domainsError, setDomainsError] = useState("");
  const [zonesError, setZonesError] = useState("");
  const [checking, setChecking] = useState(false);
  const [checkedAt, setCheckedAt] = useState(0);

  const loadDomains = useCallback(async () => {
    try {
      const r = await read<DomainsList>("domains.list");
      setDomains(r.domains);
      setEnabled(r.enabled);
      setDomainsError("");
    } catch (e) {
      setDomainsError(errMessage(e));
    }
  }, []);

  const loadZones = useCallback(async (fresh = false) => {
    setChecking(true);
    try {
      const k = await read<{ keys: CfKey[] }>("cloudflare.keys");
      setKeys(k.keys);
      if (k.keys.length) {
        const r = await read<{ zones: CfZone[]; problems?: CfProblem[] }>("cloudflare.zones", fresh ? { fresh: true } : {});
        setZones(r.zones);
        setProblems(r.problems ?? []);
        setCheckedAt(Math.floor(Date.now() / 1000));
      } else {
        setZones([]);
        setProblems([]);
      }
      setZonesError("");
    } catch (e) {
      setZonesError(errMessage(e));
    } finally {
      setChecking(false);
    }
  }, []);

  const reload = useCallback(
    async (fresh = false) => {
      if (fresh) dispatchEvent(new Event(RECHECK));
      await Promise.all([loadDomains(), loadZones(fresh)]);
    },
    [loadDomains, loadZones],
  );
  useEffect(() => void reload(), [reload]);
  const again = useCallback(() => reload(), [reload]);
  useDomainsChanged(again);

  return { domains, enabled, zones, problems, keys, domainsError, zonesError, checking, checkedAt, counts, counted, loadDomains, reload };
}

/** The sites put online, for the public domains they use. Without them the part is simply not there. */
export function useSites() {
  const [sites, setSites] = useState<OnlineSite[]>([]);
  const [error, setError] = useState("");
  const load = useCallback(async () => {
    try {
      setSites((await read<OnlineViewData>("online.view")).sites ?? []);
      setError("");
    } catch (e) {
      setError(errMessage(e));
    }
  }, []);
  useEffect(() => void load(), [load]);
  useDomainsChanged(load);
  return { sites, error, retry: load };
}
