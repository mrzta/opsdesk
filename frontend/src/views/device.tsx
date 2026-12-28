// One device: one state in the header, and tabs (/app/devices/<id>/<tab>) for everything done
// to this device. Every view renders from the one store plus live stream events.
import { DeviceAvatar } from "../icons";
import { navigate } from "../router";
import { MachineSwitcher } from "../switcher";
import { useEffect, useState } from "preact/hooks";
import { useDeviceDetail } from "../device-store";
import { ago, bytes } from "../format";
import { useDevices, useTick, watch } from "../store";
import { isWindowsPc, type Device } from "../types";
import { usePlus } from "../plus";
import { DeviceHealthTab } from "./device/health";
import { DeviceOverviewTab } from "./device/overview";
import { DeviceSharesTab } from "./device/shares";
import { openPcCodeWindow } from "./device/pc-code";
import { DeviceVpnTab } from "./device/vpn";
import { openConnectAppWindow } from "./settings/security-apps";
import { SecurityServerView } from "./security/server";
import { terminalHref, terminalTarget } from "./terminal";
import { leaveTerminalMark } from "./terminal/mark";
import { stateText } from "./state";
import { PageHead } from "../page-head";
import { GoneNotice } from "../remove-machine";
import { Skeleton } from "../ui";
import { usePveHosts } from "./proxmox/data";
import { ask } from "../modal";
import { errMessage, op } from "./network/common";
import { load } from "../store";
import { MoreHorizontal } from "lucide-preact";
import { read } from "../api";
import "../../desktop/screens/devices/phone-machines.css";
import "./device.css";

function meta(d: Device): string[] {
  const f = d.facts;
  const out: string[] = [];
  if (f.os) out.push(f.os);
  if (f.vcpus) out.push(`${f.vcpus} vCPUs`);
  if (f.ram_total) out.push(`${bytes(f.ram_total)} RAM`);
  if (f.sampled) out.push(`sampled ${ago(f.sampled)}`);
  return out;
}

type WindowsInfo = {
  edition?: string;
  version?: string;
  app_version?: string;
  user?: string;
  is_admin?: boolean;
  restart_pending?: boolean;
};

function PowerConfirm({
  d,
  action,
  close,
  reload,
}: {
  d: Device;
  action: "restart" | "shutdown";
  close: () => void;
  reload: () => void;
}) {
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const word = action === "restart" ? "Restart" : "Shut down";
  async function run() {
    setBusy(true);
    setError("");
    try {
      await op(`agent.${action}`, { host_id: d.host_id, confirm: d.host_name, delay: 60 });
      await load();
      reload();
      close();
    } catch (e) {
      setError(errMessage(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form class="flow" onSubmit={(e) => (e.preventDefault(), void run())}>
      <p>{d.name} gets <strong>60 seconds' notice</strong> before it is {action === "restart" ? "restarted" : "shut down"}.</p>
      <label class="field">
        <span>Type <strong>{d.name}</strong> to confirm</span>
        <input value={confirm} onInput={(e) => setConfirm(e.currentTarget.value)} autocomplete="off" required />
      </label>
      {error && <p class="error" role="alert">{error}</p>}
      <div class="btn-row">
        <button type="submit" class="btn" disabled={busy || confirm !== d.name}>{busy ? "Working…" : word}</button>
        <button type="button" class="btn secondary" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

type TabDef = { key: string; label: string };

export function DeviceView({ id, tab = "" }: { id: string; tab?: string }) {
  const { devices, loaded, error } = useDevices();
  const { detail, error: detailError, reload } = useDeviceDetail(id);
  const { hosts: pveHosts } = usePveHosts();
  const [windowsMachine, setWindowsMachine] = useState<{ payload?: { windows?: WindowsInfo; host?: { os?: string; os_version?: string } } } | null>(null);
  const [actionError, setActionError] = useState("");
  const [actionNote, setActionNote] = useState("");
  useTick(10);
  const d = devices.find((x) => x.id === id);
  const own = d && !d.managed ? d.vpn?.name : undefined;
  const pcVpn = own ?? (d && isWindowsPc(d) ? d.vpn?.name : undefined);
  usePlus(() => [
    ...(own ? [{ label: "Connected app", run: () => void openConnectAppWindow({ initialDevice: own }) }] : []),
    ...(pcVpn && d && (isWindowsPc(d) || ["desktop", "laptop", "other"].includes(d.type))
      ? [{ label: "Connect with the app", run: () => void openPcCodeWindow(pcVpn) }]
      : []),
  ]);
  useEffect(() => {
    if (d?.managed) watch(d.host_id); // live samples while the page is open
    return () => watch("");
  }, [d?.host_id]);
  useEffect(() => {
    if (!d || !d.managed) {
      setWindowsMachine(null);
      return;
    }
    let stop = false;
    read<{ payload?: { windows?: WindowsInfo; host?: { os?: string; os_version?: string } } }>("machines.host", { host_id: d.host_id }).then(
      (r) => !stop && setWindowsMachine(r),
      () => !stop && setWindowsMachine(null),
    );
    return () => void (stop = true);
  }, [d?.host_id, d?.facts.os]);
  if (error || !d) {
    return (
      <div class="device-page">
        <PageHead title="Devices" />
        {error ? <p class="error" role="alert">{error}</p> : loaded ? <p>No device called {id}. <a href="/app/devices">All devices</a></p> : <Skeleton />}
      </div>
    );
  }

  const isPc =
    isWindowsPc(d) ||
    !!windowsMachine?.payload?.windows ||
    /windows/i.test(windowsMachine?.payload?.host?.os || "");
  const machineWindows = detail?.health?.windows ?? windowsMachine?.payload?.windows;
  const windowsInfo: WindowsInfo = {
    edition: machineWindows?.edition || d.facts.os || windowsMachine?.payload?.host?.os || "",
    version: machineWindows?.version || windowsMachine?.payload?.host?.os_version || "",
    app_version: machineWindows?.app_version || "",
    user: machineWindows?.user || "",
    is_admin: machineWindows?.is_admin,
    restart_pending: machineWindows?.restart_pending,
  };
  const tabs: TabDef[] = [{ key: "", label: "Overview" }];
  if (d.managed) {
    tabs.push({ key: "health", label: "Health" });
    if (!isPc) tabs.push({ key: "security", label: "Security" });
  }
  if (d.vpn) tabs.push({ key: "vpn", label: "VPN and QR code" });
  if (d.managed && !isPc) tabs.push({ key: "shares", label: "Shares" });
  const active = tabs.some((t) => t.key === tab) ? tab : "";
  const base = `/app/devices/${encodeURIComponent(d.id)}`;
  const dim = d.state.key === "down" || d.state.key === "stale" || d.state.key === "waiting";
  const isPveHost = !!pveHosts?.some((h) => h.host_id === d.host_id);
  const canAct = isPc && d.state.key !== "not_connected" && d.state.key !== "down";
  const hostId = d.host_id;

  const [actionBusy, setActionBusy] = useState(false);

  async function simpleAction(action: "lock" | "cancel_power") {
    if (actionBusy) return;
    setActionBusy(true);
    setActionError("");
    setActionNote("");
    try {
      await op(`agent.${action}`, { host_id: hostId });
      await load();
      reload();
      setActionNote(action === "lock" ? "Lock requested." : "Restart or shutdown cancelled.");
    } catch (e) {
      setActionError(errMessage(e));
    } finally {
      setActionBusy(false);
    }
  }

  const state = stateText(d) || d.state.label;
  const statusLine = isPc ? [state, windowsInfo.edition, windowsInfo.version] : [state, ...meta(d)];
  const pcFacts = isPc
    ? [
        windowsInfo.user && `Signed in as ${windowsInfo.user}`,
        windowsInfo.app_version && `App ${windowsInfo.app_version}`,
        detail?.health?.protection &&
          `DNS leak protection ${detail.health.protection.dns ? "on" : "off"} · Kill switch ${detail.health.protection.kill ? "on" : "off"}`,
      ].filter(Boolean).join(" · ")
    : "";

  return (
    <div class="device-page">
      <PageHead
        icon={<DeviceAvatar d={d} size={24} />}
        back={{ label: "Devices", href: "/app/devices" }}
        title={<MachineSwitcher device={d} go={(id) => navigate(`/devices/${encodeURIComponent(id)}`)} />}
        status={statusLine.filter(Boolean).join(" · ")}
        tone={d.state.tone === "bad" || d.state.tone === "warn" ? d.state.tone : undefined}
        tabs={[
          ...tabs.map((t) => ({ label: t.label, href: t.key ? `${base}/${t.key}` : base, on: active === t.key })),
          { label: "Activity", href: `/app/activity?device=${encodeURIComponent(d.id)}`, on: false },
        ]}
        actions={(isPveHost || isPc || (d.managed && d.host_id !== "local")) && (
          <>
          {isPveHost && <a class="bt" href={`/app/devices/proxmox?host=${encodeURIComponent(d.host_id)}`}>Manage its guests</a>}
          {isPc ? (
            <>
              <a
                class="bt"
                href={canAct && d.vpn ? terminalHref(d.host_id) : undefined}
                target={canAct && d.vpn ? terminalTarget : undefined}
                aria-disabled={!canAct || !d.vpn}
                title={!canAct ? "Not connected" : !d.vpn ? "No VPN connection" : "Open a terminal"}
                onClick={(e) => (canAct && d.vpn ? leaveTerminalMark(d.host_id) : e.preventDefault())}
              >Terminal</a>
              <a
                class="bt"
                href={canAct && d.vpn ? `/app/files/app/${encodeURIComponent(d.vpn.name)}` : undefined}
                aria-disabled={!canAct || !d.vpn}
                title={!canAct ? "Not connected" : !d.vpn ? "No VPN connection" : "Open Files"}
                onClick={(e) => (!canAct || !d.vpn) && e.preventDefault()}
              >Files</a>
              {canAct ? (
                <details class="xmenu pc-actions">
                  <summary class="bt" aria-label="PC actions"><MoreHorizontal size={18} aria-hidden="true" /> Actions</summary>
                  <div class="xmenu-list" role="menu" onClick={(e) => {
                    const details = (e.currentTarget as HTMLElement).closest("details");
                    if (details) details.open = false;
                  }}>
                    <button type="button" role="menuitem" disabled={actionBusy} onClick={() => void ask<void>(`Restart ${d.name}?`, (close) => (
                      <PowerConfirm d={d} action="restart" close={() => close()} reload={reload} />
                    ))}>Restart</button>
                    <button type="button" role="menuitem" disabled={actionBusy} onClick={() => void ask<void>(`Shut down ${d.name}?`, (close) => (
                      <PowerConfirm d={d} action="shutdown" close={() => close()} reload={reload} />
                    ))}>Shut down</button>
                    <button type="button" role="menuitem" disabled={actionBusy} onClick={() => void simpleAction("lock")}>{actionBusy ? "Working…" : "Lock"}</button>
                    <button type="button" role="menuitem" disabled={actionBusy} onClick={() => void simpleAction("cancel_power")}>Cancel restart</button>
                  </div>
                </details>
              ) : (
                <button type="button" class="bt" disabled title="Not connected">Actions</button>
              )}
            </>
          ) : (
            d.managed && d.host_id !== "local" && <a class="bt" href={terminalHref(d.host_id)} target={terminalTarget} onClick={() => leaveTerminalMark(d.host_id)}>Terminal</a>
          )}
          </>
        )}
      />
      <GoneNotice device={d} onRemoved={() => navigate("/devices")} />
      {pcFacts && <p class="muted pc-header-meta">{pcFacts}</p>}
      {isPc && windowsInfo.restart_pending && <p class="warn-text pc-restart-note" role="status">Windows is waiting for a restart.</p>}
      {isPc && d.state.key === "not_connected" && (
        <p class="muted pc-disconnected" role="status">
          Not connected. The app works only while someone is signed in to Windows.
          {d.state.since ? ` Last seen ${ago(d.state.since)}.` : ""}
        </p>
      )}
      {actionError && <p class="error" role="alert">{actionError}</p>}
      {actionNote && <p class="ok-note" role="status">{actionNote}</p>}
      {detailError && <p class="error" role="alert">{detailError} <button type="button" class="btn secondary" onClick={reload}>Try again</button></p>}

      {active === "" && <DeviceOverviewTab device={d} detail={detail} base={base} dim={dim} windowsPc={isPc} reload={reload} />}

      {active === "health" && d.managed && (
        <DeviceHealthTab device={d} health={detail?.health ?? null} reload={reload} windowsPc={isPc} />
      )}
      {active === "security" && d.managed && (
        <SecurityServerView hostId={d.host_id} embedded />
      )}
      {active === "vpn" && d.vpn && (detail || !detailError) && (
        <DeviceVpnTab device={d} vpn={detail?.vpn ?? null} reload={reload} />
      )}
      {active === "shares" && d.managed && (detail || !detailError) && (
        <DeviceSharesTab device={d} shares={detail?.shares ?? null} reload={reload} />
      )}
    </div>
  );
}
