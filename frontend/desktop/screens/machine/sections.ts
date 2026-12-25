// Which sections a machine has. Apart from the screens, which load when one is opened.
import { isWindowsPc, type Device } from "../../../src/types";

export function sections(device: Device): { key: string; label: string }[] {
  const pc = isWindowsPc(device);
  return [
    ...(device.managed ? [{ key: "health", label: "Health" }] : []),
    ...(device.managed && !pc ? [{ key: "security", label: "Security" }] : []),
    ...(device.vpn ? [{ key: "vpn", label: "VPN and QR code" }] : []),
    ...(device.managed && !pc ? [{ key: "shares", label: "Shares" }] : []),
    { key: "settings", label: "Settings" },
  ];
}
