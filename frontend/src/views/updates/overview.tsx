// Updates overview: the Waiting tab became this dense page. One read fills every section; polling
// updates it in place, keeping open rows, filters and sort.
import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { read } from "../../api";
import { navigate, useSearch } from "../../router";
import { useDevices } from "../../store";
import { PanelError } from "../dash/bits";
import { errMessage, op } from "../network/common";
import { cveFleetNumbers, type CvesResult } from "./cves";
import { loadCves } from "../../cves-data";
import { AttentionPanel, FactsStrip, type FactKey } from "./overview-facts";
import { ContainersSection } from "./overview-containers";
import { usePhone } from "./overview-fold";
import { HistoryPanel } from "./overview-history";
import { PackagesSection, type PkgFilter } from "./overview-packages";
import { ComingUpPanel, LatelyPanel } from "./overview-recent";
import { ServersSection } from "./overview-servers";
import { type OvAttention, type OvData } from "./overview-types";
import { tellFailed } from "../../crash";

export type AutoAction = { host_id: string; kind: string; token: number };

function LoadingSections() {
  return <p class="s" role="status">Loading updates…</p>;
}

export function OverviewTab() {
  const { devices } = useDevices();
  const phone = usePhone();
  const [data, setData] = useState<OvData | null>(null);
  const [cves, setCves] = useState<CvesResult | null>(null);
  const [error, setError] = useState("");
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [serverFilter, setServerFilter] = useState("");
  const [pkgFilter, setPkgFilter] = useState<PkgFilter>("all");
  const [pkgQuery, setPkgQuery] = useState("");
  const [newerOnly, setNewerOnly] = useState(false);
  const [autoAction, setAutoAction] = useState<AutoAction | null>(null);
  const [busyAttn, setBusyAttn] = useState("");
  const alive = useRef(true);

  const load = useCallback(() => {
    const first = read<OvData>("patching.overview").then(
      (r) => {
        if (alive.current) {
          setData(r);
          setError("");
        }
      },
      (e) => {
        if (alive.current) setError(errMessage(e));
      },
    );
    const second = loadCves().then(
      (r) => {
        if (alive.current) setCves(r);
      },
      () => {},
    );
    return Promise.all([first, second]);
  }, []);

  useEffect(() => {
    alive.current = true;
    void load();
    const tick = () => {
      if (!document.hidden) void load();
    };
    const t = setInterval(tick, 15000);
    document.addEventListener("visibilitychange", tick);
    return () => {
      alive.current = false;
      clearInterval(t);
      document.removeEventListener("visibilitychange", tick);
    };
  }, [load]);

  const scrollTo = (id: string) =>
    setTimeout(() => {
      const el = document.getElementById(id) as HTMLDetailsElement | null;
      if (el && el.tagName === "DETAILS") el.open = true;
      el?.scrollIntoView({ block: "start" });
    }, 0);

  const openServer = (hostId: string) => {
    setServerFilter("");
    setOpen((prev) => new Set(prev).add(hostId));
    setTimeout(() => document.getElementById(`uo-srv-${hostId}`)?.scrollIntoView({ block: "center" }), 0);
  };
  // A link to one server (/app/updates?server=<id>) opens its row and brings it into view.
  const asked = new URLSearchParams(useSearch()).get("server") ?? "";
  const askedHost = devices.find((d) => d.id === asked)?.host_id ?? asked;
  const there = !!data?.servers.some((s) => s.host_id === askedHost);
  useEffect(() => {
    if (there) openServer(askedHost);
  }, [there, askedHost]);
  const toggleServer = (hostId: string) =>
    setOpen((prev) => {
      const next = new Set(prev);
      if (next.has(hostId)) next.delete(hostId);
      else next.add(hostId);
      return next;
    });

  const onFact = (key: FactKey) => {
    if (key === "security") {
      setPkgFilter("security");
      setPkgQuery("");
      scrollTo("uo-packages");
    } else if (key === "other") {
      setServerFilter("other");
      scrollTo("uo-servers");
    } else if (key === "containers") {
      setNewerOnly(true);
      scrollTo("uo-containers");
    } else if (key === "restart") {
      setServerFilter("restart");
      scrollTo("uo-servers");
    } else if (key === "last_failure") {
      navigate("/updates/history?failed=1");
    } else if (key === "cves") {
      scrollTo("uo-cves");
    } else {
      scrollTo("uo-upcoming");
    }
  };

  const onAttentionAction = (a: OvAttention) => {
    setServerFilter("");
    setOpen((prev) => new Set(prev).add(a.host_id));
    if (a.action.kind === "check") {
      setBusyAttn(a.id);
      const windows = data?.servers.find((s) => s.host_id === a.host_id)?.is_windows;
      void op(windows ? "agent.updates_check" : "patching.refresh", { host_id: a.host_id })
        .then(() => load(), (e) => tellFailed(e, "Not checked"))
        .finally(() => setBusyAttn(""));
      setTimeout(() => document.getElementById(`uo-srv-${a.host_id}`)?.scrollIntoView({ block: "center" }), 0);
      return;
    }
    setAutoAction({ host_id: a.host_id, kind: a.action.kind, token: Date.now() });
    setTimeout(() => document.getElementById(`uo-srv-${a.host_id}`)?.scrollIntoView({ block: "center" }), 0);
  };

  if (!data) {
    if (error) return <PanelError what="Updates overview" message={error} retry={() => void load()} />;
    return <LoadingSections />;
  }

  const cveFact = cves ? cveFleetNumbers(cves.items) : data.facts.cves ?? null;

  return (
    <div class="uo-page">
      {error && <PanelError what="Updates overview" message={error} retry={() => void load()} />}
      <FactsStrip facts={data.facts} onFact={onFact} cves={cveFact} />
      <AttentionPanel items={data.attention} onAction={onAttentionAction} busyId={busyAttn} />
      <ServersSection
        servers={data.servers}
        devices={devices}
        cves={cves}
        filter={serverFilter}
        onClearFilter={() => setServerFilter("")}
        open={open}
        onToggle={toggleServer}
        onActed={() => void load()}
        phone={phone}
        autoAction={autoAction}
        onAutoDone={() => setAutoAction(null)}
      />
      <PackagesSection
        packages={data.packages}
        filter={pkgFilter}
        setFilter={setPkgFilter}
        query={pkgQuery}
        setQuery={setPkgQuery}
        onOpenServer={openServer}
        folded={phone}
      />
      <ContainersSection containers={data.containers} newerOnly={newerOnly} setNewerOnly={setNewerOnly} folded={phone} />
      <div class="uo-pair">
        <div class="uo-col">
          <ComingUpPanel events={data.coming_up} phone={phone} />
          <HistoryPanel history={data.history} />
        </div>
        <LatelyPanel runs={data.lately} phone={phone} />
      </div>
    </div>
  );
}
