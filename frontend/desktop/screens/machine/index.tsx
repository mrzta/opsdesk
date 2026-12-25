// The sections of one machine: health and drives, security, VPN access, shares and its own settings.
import { useEffect } from "preact/hooks";
import { useDeviceDetail } from "../../../src/device-store";
import { load, useDevices, watch } from "../../../src/store";
import type { Device } from "../../../src/types";
import { goHome, goMachine } from "../../nav";
import { Health } from "./health";
import { Security } from "./security";
import { Settings } from "./settings";
import { sections } from "./sections";
import { Shares } from "./shares";
import { Vpn } from "./vpn";
import "./machine.css";

export function Screen({ path }: { path: string }) {
  const [, , rawId = "", tab = ""] = path.split("?")[0].split("/");
  let id = rawId;
  try {
    id = decodeURIComponent(rawId);
  } catch {
    // shown as not found
  }
  const { devices, loaded, error } = useDevices();
  const device = devices.find((d) => d.id === id);
  // This server gets another id when it is connected as a managed server; a page left open follows it.
  const own = !device && id === "host-local" ? devices.find((d) => d.this_server) : undefined;
  useEffect(() => {
    if (own) goMachine(own.id);
  }, [own?.id]);
  if (error) {
    return (
      <div class="mt-screen">
        <p class="dk-err" role="alert">{error}</p>
        <div><button type="button" class="dk-btn" onClick={() => void load()}>Try again</button></div>
      </div>
    );
  }
  if (!device) {
    return loaded ? (
      <div class="mt-screen">
        <p class="dk-muted">No device called {id}.</p>
        <div><button type="button" class="dk-btn" onClick={goHome}>Back to Home</button></div>
      </div>
    ) : (
      <p class="dk-muted" role="status">Loading…</p>
    );
  }
  const key = sections(device).some((s) => s.key === tab) ? tab : "settings";
  return <Section key={`${device.id}/${key}`} device={device} tab={key} />;
}

function Section({ device, tab }: { device: Device; tab: string }) {
  const { detail, error, reload } = useDeviceDetail(device.id);
  useEffect(() => {
    if (device.managed && device.host_id) watch(device.host_id); // live samples; the machine page stops them
  }, [device.host_id]);
  const props = detail && { device, detail, reload };
  return (
    <div class="mt-screen">
      {!props ? (
        !error && <p class="dk-muted" role="status">Loading…</p>
      ) : tab === "health" ? (
        <Health {...props} />
      ) : tab === "security" ? (
        <Security device={device} />
      ) : tab === "vpn" ? (
        <Vpn {...props} />
      ) : tab === "shares" ? (
        <Shares {...props} />
      ) : (
        <Settings {...props} />
      )}
    </div>
  );
}
