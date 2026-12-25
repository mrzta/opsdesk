// Where a machine's files come from. No password is ever asked here: a server is reached with the key OpsDesk manages
// it with, a PC through its app.
import { type Device, isWindowsPc } from "../../src/types";
import type { Spot } from "../../src/views/files/ops";

/** `root` is the top folder: "" for a PC's drive list, a path on a server. */
export type Source = { spot: Spot; root: string };

export function canFiles(device: Device): boolean {
  return device.managed && (!isWindowsPc(device) || !!device.vpn);
}

/** OpsDesk's own server is only known from inside its container until it has been connected itself. */
export const notConnected = (device: Device) => device.this_server && device.host_id === "local";

export function sourceOf(device: Device): Source {
  if (isWindowsPc(device) && device.vpn) return { spot: { kind: "app", cid: device.vpn.name, bucket: "" }, root: "" };
  return { spot: { kind: "sftp", cid: device.host_id, bucket: "" }, root: "/" };
}
