// One machine: what it is, what needs you there, and its files and terminal when they are open.
import { useEffect, useRef, useState } from "preact/hooks";
import { MachineSwitcher } from "../src/switcher";
import type { ShellMenuAt } from "./screens/shelltools";
import { useDeviceDetail, useLiveMetrics } from "../src/device-store";
import { page } from "../src/lazy";
import { load, serverNow, useAttention, useDevices, useTick, watch } from "../src/store";
import type { AttentionItem, Device } from "../src/types";
import { AttentionList, sortForYou } from "./attention";
import { MachineActions } from "./device-actions";
import { goHome, goMachine } from "./nav";
import { PageHead } from "../src/page-head";
import { canFiles, FilesPane } from "./panes/files";
import { canTerminal, TerminalPane } from "./panes/terminal";
import { DeviceIcon, Meter, toneClass, typeName } from "./pieces";
import { sections } from "./screens/machine/sections";
import { Boundary } from "../src/boundary";
import "./machine.css";
import "./screens/machine/phone.css";

const Section = page<{ path: string }>(() => import("./screens/machine").then((m) => m.Screen));

function onFor(ts: number): string {
  const s = Math.max(0, serverNow() - ts);
  if (s < 3600) return `on for ${Math.max(1, Math.round(s / 60))} min`;
  if (s < 86400) return `on for ${Math.floor(s / 3600)} h`;
  const days = Math.floor(s / 86400);
  return `on for ${days} ${days === 1 ? "day" : "days"}`;
}

function isFor(item: AttentionItem, device: Device): boolean {
  if (item.target.kind === "device") {
    return item.target.id === device.id || (!!device.host_id && item.target.id === device.host_id);
  }
  // Never by name: two machines can have the same one.
  return !!device.host_id && item.target.url.split(/[/?#]/).includes(device.host_id);
}

export function Machine({ id, tab, open }: { id: string; tab: string; open: "" | "files" | "terminal" }) {
  const { devices, loaded, error } = useDevices();
  const device = devices.find((d) => d.id === id);
  // This server gets another id when it is connected as a managed server; a page left open follows it.
  const own = !device && id === "host-local" ? devices.find((d) => d.this_server) : undefined;
  useEffect(() => {
    if (own) goMachine(own.id);
  }, [own?.id]);
  if (error || !device) {
    return (
      <div>
        <PageHead title="Devices" />
        <div class="dk-page">
          {error ? (
            <>
              <p class="dk-err" role="alert">{error}</p>
              <div><button type="button" class="dk-btn" onClick={() => void load()}>Try again</button></div>
            </>
          ) : loaded ? (
            <>
              <p class="dk-muted">No device called {id}.</p>
              <div><button type="button" class="dk-btn" onClick={goHome}>Back to Home</button></div>
            </>
          ) : (
            <p class="dk-muted" role="status">Loading…</p>
          )}
        </div>
      </div>
    );
  }
  return <MachineView key={device.id} device={device} tab={tab} open={open} />;
}

function MachineView({ device, tab, open }: { device: Device; tab: string; open: "" | "files" | "terminal" }) {
  const { detail, error: detailError, reload } = useDeviceDetail(device.id);
  const { items, loaded: attentionLoaded, error: attentionError } = useAttention();
  const live = useLiveMetrics(device.managed ? device.host_id : "");
  const [filesOpen, setFilesOpen] = useState(() => canFiles(device) && open === "files");
  const [terminalOpen, setTerminalOpen] = useState(() => canTerminal(device) && open === "terminal");
  const [status, setStatus] = useState<{ text: string; bad: boolean } | null>(null);
  const [menu, setMenu] = useState<ShellMenuAt | null>(null);
  useTick(30);
  // Once shown, the overview stays behind the section tabs: a running terminal must not end.
  const overview = useRef(false);
  if (!tab) overview.current = true;

  useEffect(() => {
    if (device.managed && device.host_id) watch(device.host_id);
    return () => watch("");
  }, [device.managed, device.host_id]);

  useEffect(() => {
    if (open === "files" && canFiles(device)) setFilesOpen(true);
    if (open === "terminal" && canTerminal(device)) setTerminalOpen(true);
  }, [open, device.id]);

  const here = `/devices/${encodeURIComponent(device.id)}`;
  const filesOk = canFiles(device);
  const termOk = canTerminal(device);
  const mine = sortForYou(items.filter((item) => !item.dismissed && isFor(item, device)));
  const payload = live?.payload;
  const diskLive = payload?.disk?.root?.pct ?? payload?.disk?.mounts?.[0]?.pct;
  const values = {
    disk: diskLive ?? device.metrics?.disk.value ?? null,
    mem: payload?.mem?.pct ?? device.metrics?.mem.value ?? null,
    cpu: payload?.cpu ?? device.metrics?.cpu.value ?? null,
  };
  const tones = {
    disk: device.metrics?.disk.tone ?? "idle",
    mem: device.metrics?.mem.tone ?? "idle",
    cpu: device.metrics?.cpu.tone ?? "idle",
  };

  const parts: string[] = [];
  if (device.facts.os || !device.this_server) parts.push(device.facts.os || typeName(device));
  const place = detail?.vpn?.place_label?.trim();
  if (place) parts.push(place);
  if (device.this_server) parts.push("This server");
  const booted = detail?.updates?.hostinfo?.booted_at;
  if (booted) parts.push(onFor(booted));
  else if (device.state.label) parts.push(device.state.label);

  const refresh = () => {
    void load();
    reload();
  };

  return (
    <div>
      <PageHead
        icon={<span class={`dk-mavatar ${toneClass(device.state.tone)}`}><DeviceIcon device={device} size={30} /></span>}
        back={{ label: "Devices", href: "/app/devices" }}
        title={
          <span onContextMenu={(e) => (e.preventDefault(), setMenu({ x: e.clientX, y: e.clientY }))}>
            <MachineSwitcher device={device} go={(id) => goMachine(id)} />
          </span>
        }
        status={parts.join(", ")}
        tone={device.state.tone === "bad" || device.state.tone === "warn" ? device.state.tone : undefined}
        actions={
          <MachineActions
            device={device}
            detail={detail}
            menu={menu}
            setMenu={setMenu}
            onChanged={refresh}
            onStatus={(text, bad = false) => setStatus(text ? { text, bad } : null)}
          />
        }
        tabs={[
          { label: "Overview", href: `/app${here}`, on: !tab },
          ...sections(device).map((s) => ({ label: s.label, href: `/app${here}/${s.key}`, on: tab === s.key })),
        ]}
      />
      <div class="dk-page dk-machine">
      {detailError && (
        <p class="dk-err" role="alert">
          {detailError}{" "}
          <button type="button" class="dk-link" onClick={reload}>Try again</button>
        </p>
      )}
      {status && (
        <p class={status.bad ? "dk-err" : "dk-ok"} role={status.bad ? "alert" : "status"}>
          {status.text}
        </p>
      )}
      {tab && <Boundary name="machine section" reset={tab}><Section path={`${here}/${tab}`} /></Boundary>}
      {overview.current && (<div class="dk-overview" hidden={!!tab}>
      {device.managed && (
        <div class="dk-meters">
          <Meter label="Disk" value={values.disk} tone={tones.disk} />
          <Meter label="Memory" value={values.mem} tone={tones.mem} />
          <Meter label="Processor" value={values.cpu} tone={tones.cpu} />
        </div>
      )}

      <section class="dk-needs" aria-label={`Things that need you on ${device.name}`}>
        {attentionError ? (
          <p class="dk-err" role="alert">{attentionError}</p>
        ) : !attentionLoaded ? (
          <p class="dk-muted" role="status">Loading…</p>
        ) : mine.length ? (
          <AttentionList items={mine} />
        ) : (
          <p class="dk-muted">
            {device.state.tone === "warn" || device.state.tone === "bad"
              ? `${device.state.label}.`
              : "Nothing needs you on this machine."}
          </p>
        )}
      </section>

      {!filesOk && !termOk ? (
        <p class="dk-muted">
          {device.managed
            ? "Files and a terminal are not available on this device."
            : "Files and a terminal are only for managed machines."}
        </p>
      ) : (
        <>
          {((filesOk && !filesOpen) || (termOk && !terminalOpen)) && (
            <div class="dk-panebtns">
              {filesOk && !filesOpen && (
                <button type="button" class="dk-btn" onClick={() => setFilesOpen(true)}>Open files</button>
              )}
              {termOk && !terminalOpen && (
                <button type="button" class="dk-btn" onClick={() => setTerminalOpen(true)}>Open terminal</button>
              )}
            </div>
          )}
          {(filesOk && filesOpen || termOk && terminalOpen) && (
            <div class={`dk-split${(filesOk && filesOpen) && (termOk && terminalOpen) ? "" : " one"}`}>
              {filesOk && filesOpen && <Boundary name="files pane" close={() => setFilesOpen(false)}><FilesPane device={device} onClose={() => setFilesOpen(false)} /></Boundary>}
              {termOk && terminalOpen && <Boundary name="terminal pane" close={() => setTerminalOpen(false)}><TerminalPane device={device} onClose={() => setTerminalOpen(false)} /></Boundary>}
            </div>
          )}
        </>
      )}
      </div>)}
      </div>
    </div>
  );
}
