// One Proxmox guest: its head with power actions, and the sections around it.
import { leaveTerminalMark } from "../terminal/mark";
import { useEffect, useRef, useState } from "preact/hooks";
import { call, read } from "../../api";
import { navigate } from "../../router";
import {
  guestName, guestPath, guestRefOf, guestType, hostPath, liveFor, show, statusTone, statusWord,
  type HostData, type PveGuestDetail,
} from "./data";
import { Overview } from "./overview";
import { GuestDisks } from "./guest-disks";
import { GuestSettings } from "./settings";
import { GuestFirewall } from "./firewall";
import { Snapshots } from "./snapshots";
import { Backups } from "./backups";
import { JobPanel, TasksScreen } from "./tasks";
import { guestMenuItems } from "./guest-actions";
import { Menu, menuPoint, type MenuAt } from "./menu";
import { openPower } from "./power";
import { Nothing, State, Status } from "./bits";
import { failText } from "../../crash";
import { PageTabs } from "../../page-head";

const TABS = [
  ["", "Overview"],
  ["settings", "Settings"],
  ["disks", "Disks"],
  ["firewall", "Firewall"],
  ["recovery", "Snapshots & backups"],
  ["tasks", "Tasks"],
] as const;

export function GuestScreen({ hostId, kind, vmid, tab, data, keepHost, changed }: {
  hostId: string; kind: string; vmid: number; tab: string; data: HostData; keepHost: string; changed: () => void;
}) {
  const view = data.view;
  const summary = view?.guests.find((g) => g.kind === kind && g.vmid === vmid);
  const node = summary?.node || data.node;
  const live = liveFor(data.stats, kind, vmid, node);
  const status = live?.status || summary?.status || "stopped";
  const [detail, setDetail] = useState<PveGuestDetail | null>(null);
  const [detailError, setDetailError] = useState("");
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [menu, setMenu] = useState<MenuAt | null>(null);
  const [powerBusy, setPowerBusy] = useState(false);
  const powerLock = useRef(false);
  const detailSeq = useRef(0);
  const [recoveryPart, setRecoveryPart] = useState<"snapshots" | "backups">(tab === "backups" ? "backups" : "snapshots");

  async function loadDetail() {
    if (!hostId || !node) return;
    const seq = ++detailSeq.current;
    try {
      const r = await read<{ guest: PveGuestDetail }>("proxmox.guest", { host_id: hostId, node, kind, vmid });
      if (seq !== detailSeq.current) return;
      setDetail(r.guest);
      setDetailError("");
    } catch (e) {
      if (seq === detailSeq.current) setDetailError(failText(e));
    }
  }
  useEffect(() => {
    if (!node) return;
    setDetail(null);
    setDetailError("");
    setError("");
    setNote("");
    void loadDetail();
    return () => { detailSeq.current++; };
  }, [hostId, node, kind, vmid]);
  useEffect(() => {
    if (tab === "backups") setRecoveryPart("backups");
    else if (tab === "snapshots") setRecoveryPart("snapshots");
  }, [tab]);

  async function reloadAll() {
    await Promise.all([data.reloadView(), loadDetail()]);
    data.refreshStats();
    changed();
  }

  async function simple(fn: () => Promise<unknown>, done: string) {
    if (powerLock.current) return;
    powerLock.current = true;
    setPowerBusy(true);
    setError("");
    setNote("");
    try {
      await fn();
      setNote(done);
      await reloadAll();
    } catch (e) {
      setError(failText(e));
    } finally {
      powerLock.current = false;
      setPowerBusy(false);
    }
  }

  const active = tab === "snapshots" || tab === "backups"
    ? "recovery"
    : tab === "hardware"
      ? "settings"
      : TABS.some(([k]) => k === tab) ? tab : "";
  if (data.viewError && !view) {
    return (
      <div class="px-stack">
        <p class="dk-err" role="alert">{data.viewError}</p>
        <div class="px-actions"><button type="button" class="dk-btn" onClick={() => show(hostPath(hostId, "guests"))}>Back to guests</button></div>
      </div>
    );
  }
  if (!view) return <p class="dk-muted" role="status">Reading the guest…</p>;
  if (!summary) {
    return (
      <Nothing title="This guest is not on that Proxmox host" action={<button type="button" class="dk-btn" onClick={() => show(hostPath(hostId, "guests"))}>Back to guests</button>}>
        It may have been deleted or moved.
      </Nothing>
    );
  }
  const hostName = view.host_name || hostId;
  const g = guestRefOf(hostId, hostName, summary.node, summary, status, view.backup_storages, keepHost);
  const name = guestName(summary);

  const runPower = (action: string) => {
    if (powerLock.current) return;
    if (action === "start") void simple(() => call("proxmox.power", { host_id: hostId, node: g.node, kind, vmid, action }), `Starting ${name}.`);
    else if (action === "resume" && !g.thisServer) void simple(() => call("proxmox.power", { host_id: hostId, node: g.node, kind, vmid, action }), `Resuming ${name}.`);
    else openPower(g, action, () => void reloadAll());
  };

  const openHeaderMenu = (e: MouseEvent) => {
    const at = menuPoint(e);
    setMenu({ ...at, title: name, items: guestMenuItems(g, (fn, done) => void simple(fn, done), () => void reloadAll(), true, powerBusy) });
  };

  return (
    <div class="px-stack">
      <div class="px-head">
        <h2 class="ph-section">{name}</h2>
        <State tone={statusTone(status)}>{statusWord(status)}</State>
        <span class="dk-muted">{guestType(summary)}</span>
        {summary.this_server && <span class="px-tag">Runs OpsDesk</span>}
        {summary.device_id && (
          <button type="button" class="dk-link" onClick={() => { if (location.pathname.startsWith("/desktop")) { history.pushState(null, "", `/desktop/#/m/${encodeURIComponent(summary.device_id)}`); dispatchEvent(new PopStateEvent("popstate")); } else { navigate(`/devices/${encodeURIComponent(summary.device_id)}`); } }}>{summary.host_name || "Linked device"}</button>
        )}
        <div class="px-acts">
          <button type="button" class="dk-btn" onClick={() => show(hostPath(hostId, "guests"))}>All guests</button>
          {status === "stopped" && <button type="button" class="dk-btn primary" disabled={powerBusy} onClick={() => runPower("start")}>{powerBusy ? "Starting…" : "Start"}</button>}
          {status === "running" && (
            <>
              <button type="button" class="dk-btn" onClick={() => runPower("shutdown")}>Shut down</button>
              <button type="button" class="dk-btn" onClick={() => runPower("reboot")}>Restart</button>
            </>
          )}
          {status === "suspended" && <button type="button" class="dk-btn primary" disabled={powerBusy} onClick={() => runPower("resume")}>{powerBusy ? "Resuming…" : "Resume"}</button>}
          {kind === "lxc" && (
            <button type="button" class="dk-btn" onClick={() => (leaveTerminalMark(hostId), navigate(`/terminal?host=${encodeURIComponent(hostId)}&guest=${vmid}`))}>Console</button>
          )}
          <button type="button" class="dk-btn" aria-label="More actions" aria-haspopup="menu" onClick={openHeaderMenu}>…</button>
        </div>
      </div>
      {summary.this_server && <p class="dk-muted">OpsDesk runs on this guest, so it cannot be paused, reset or deleted here.</p>}
      <PageTabs label="Guest sections" tabs={TABS.map(([key, label]) => ({ label, href: `/app${guestPath(hostId, kind, vmid, key, keepHost)}`, on: active === key }))} />
      <Status error={error} note={note} />
      <JobPanel jobs={data.jobs} onTasks={() => show(guestPath(hostId, kind, vmid, "tasks", keepHost))} />
      {detailError && (
        <p class="dk-err" role="alert">
          {detailError} <button type="button" class="dk-link" onClick={() => void loadDetail()}>Try again</button>
        </p>
      )}
      {active !== "tasks" && !detail && !detailError && active !== "settings" && active !== "disks" && active !== "firewall" && <p class="dk-muted" role="status">Reading the guest…</p>}
      {detail && active === "" && <Overview g={{ ...summary, live, status }} detail={detail} live={live} />}
      {active === "settings" && <GuestSettings hostId={hostId} node={g.node} kind={g.kind === "qemu" ? "qemu" : "lxc"} vmid={vmid} name={name} onChanged={() => void reloadAll()} />}
      {active === "disks" && <GuestDisks hostId={hostId} node={g.node} kind={g.kind === "qemu" ? "qemu" : "lxc"} vmid={vmid} name={name} onChanged={() => void reloadAll()} />}
      {active === "firewall" && <GuestFirewall hostId={hostId} node={g.node} kind={g.kind === "qemu" ? "qemu" : "lxc"} vmid={vmid} name={name} />}
      {detail && active === "recovery" && (
        <div class="px-stack">
          <div class="px-seg" role="group" aria-label="Snapshots or backups">
            <button type="button" class={recoveryPart === "snapshots" ? "on" : ""} aria-pressed={recoveryPart === "snapshots"} onClick={() => setRecoveryPart("snapshots")}>Snapshots</button>
            <button type="button" class={recoveryPart === "backups" ? "on" : ""} aria-pressed={recoveryPart === "backups"} onClick={() => setRecoveryPart("backups")}>Backups</button>
          </div>
          {recoveryPart === "snapshots"
            ? <Snapshots g={g} detail={detail} reloadAll={reloadAll} />
            : <Backups g={g} view={view} reloadAll={reloadAll} />}
        </div>
      )}
      {active === "tasks" && <TasksScreen hostId={hostId} node={summary.node} vmid={vmid} />}
      {menu && <Menu at={menu} onClose={() => setMenu(null)} />}
    </div>
  );
}
