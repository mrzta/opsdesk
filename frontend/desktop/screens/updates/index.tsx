// Updates in the desktop app: machines on the left, the chosen one on the right; Schedule and History as
// tabs. Weaknesses are on Security.
import { useEffect, useRef, useState } from "preact/hooks";
import { call } from "../../../src/api";
import { decode, navigate, useSearch } from "../../../src/router";
import { useDevices, useTick } from "../../../src/store";
import { PageHead } from "../../../src/page-head";
import { ACTIVE_JOB, checkEvery, fleetStatus, managed, type Rollout, waitingCount } from "../../../src/views/updates/common";
import type { CvesResult } from "../../../src/views/updates/cves";
import { deviceForHost, type OvData } from "../../../src/views/updates/overview-types";
import { useItemScroll } from "../apps/phone";
import { Fleet, updateAll } from "./fleet";
import { History } from "./history";
import { MachineList } from "./list";
import { MachineUpdates } from "./machine";
import { Schedule } from "./schedule";
import { quietly, useRead, Wait } from "./ui";
import { refreshStores, show } from "./util";
import "./updates.css";
import "./phone-updates.css";

export function Screen({ path }: { path: string }) {
  const [part = ""] = path.split("?")[0].slice("/updates".length).split("/").filter(Boolean).map(decode);
  const tab = ["", "schedule", "history"].includes(part) ? part : "";
  const query = new URLSearchParams(useSearch());
  const asked = query.get("server") ?? "";
  const { devices, loaded: devicesLoaded } = useDevices();
  const overview = useRead<OvData>("patching.overview", {}, 15000);
  const [running, setRunning] = useState(false);
  const rollout = useRead<Rollout>("patching.rollout", { mode: "all", reboot: false }, running ? 5000 : 60000);
  const cves = useRead<CvesResult>("security.cves", {}, 60000);
  const [said, setSaid] = useState<{ text: string; bad: boolean } | null>(null);
  useTick(15);

  useEffect(() => {
    const on = (e: Event) => setSaid((e as CustomEvent<{ text: string; bad: boolean }>).detail);
    addEventListener("up:say", on);
    return () => removeEventListener("up:say", on);
  }, []);

  const job = rollout.data?.job;
  useEffect(() => setRunning(!!job && ACTIVE_JOB.includes(job.status)), [job?.status]);

  const data = overview.data;
  const host = devices.find((d) => d.id === asked)?.host_id ?? asked;
  const server = data?.servers.find((s) => s.host_id === host);
  const installing = !!server?.install && ["searching", "downloading", "installing"].includes(server.install.state);
  const [checkingAll, setCheckingAll] = useState(false);
  const reloadRef = useRef(overview.reload);
  reloadRef.current = overview.reload;
  useEffect(() => {
    if (!installing) return;
    const t = setInterval(() => !document.hidden && void reloadRef.current(true), 5000);
    return () => clearInterval(t);
  }, [installing]);

  useItemScroll(tab || (server?.host_id ?? ""));

  const linux = managed(devices);
  const checkAll = () => {
    if (checkingAll) return;
    setCheckingAll(true);
    void quietly(
      () => checkEvery(linux, (host_id) => call("patching.refresh", { host_id }), refreshStores),
      "Checked every server.",
      refreshStores,
    ).finally(() => setCheckingAll(false));
  };
  const showCves = (hostId: string) => navigate(`/updates/security?cves=${encodeURIComponent(hostId)}`);
  const head = devicesLoaded ? fleetStatus(devices) : undefined;
  const w = waitingCount(devices);
  const tabs = [
    { label: "Updates", href: "/app/updates", on: tab === "", count: w.servers || undefined },
    { label: "Schedule", href: "/app/updates/schedule", on: tab === "schedule" },
    { label: "History", href: "/app/updates/history", on: tab === "history" },
  ];

  return (
    <div class="up-screen">
      <PageHead
        title="Updates"
        status={head?.text}
        tone={head?.tone}
        tabs={tabs}
        actions={(
          <>
            <button type="button" class="dk-btn up-sm" disabled={!linux.length || checkingAll} onClick={checkAll}>{checkingAll ? "Checking…" : "Check all"}</button>
            <button type="button" class="dk-btn up-sm primary" disabled={!linux.length || running} onClick={updateAll}>Update all…</button>
          </>
        )}
      />
      <div class="up-body">
        {((overview.error && data) || said?.text) && (
          <div class="up-said">
            {overview.error && data && <p class="dk-err" role="alert">{overview.error}</p>}
            {said?.text && (
              <p class={said.bad ? "dk-err" : "dk-ok"} role={said.bad ? "alert" : "status"}>
                {said.text}{" "}
                <button type="button" class="dk-link" onClick={() => setSaid(null)}>Dismiss</button>
              </p>
            )}
          </div>
        )}

        {tab === "" && (
          !data ? (
            <Wait what="Updates" error={overview.error} retry={overview.reload} />
          ) : (
            <div class={`ph-split up-split${server ? " up-selected" : ""}`}>
              <MachineList servers={data.servers} devices={devices} selected={server?.host_id ?? ""} />
              <div
                class="up-pane"
                key={server?.host_id ?? ""}
                onKeyDown={(e) => {
                  if (e.key !== "Escape" || !server || e.defaultPrevented) return;
                  const t = e.target as HTMLElement | null;
                  if (document.querySelector("dialog[open]") || t?.closest("input, textarea, select, [role='menu']")) return;
                  show("/updates");
                }}
              >
                {server ? (
                  <>
                    <button type="button" class="dk-link phone-back" onClick={() => show("/updates")}>All machines</button>
                    <MachineUpdates s={server} device={deviceForHost(devices, server.host_id)} cves={cves.data} manage={query.get("manage") === "1"} onCves={showCves} />
                  </>
                ) : (
                  <>
                    {asked && <p class="dk-muted">No managed machine called {asked}.</p>}
                    <Fleet data={data} devices={devices} rollout={rollout.data} cves={cves.data} onCves={() => showCves("")} />
                  </>
                )}
              </div>
            </div>
          )
        )}
        {tab === "schedule" && <div class="up-pane"><Schedule devices={devices} rollout={rollout.data} error={rollout.error} reload={rollout.reload} /></div>}
        {tab === "history" && <div class="up-pane"><History devices={devices} data={data} /></div>}
        <p class="dk-muted"><a class="dk-link" href="/app/updates/security">Weaknesses are on Security</a></p>
      </div>
    </div>
  );
}
