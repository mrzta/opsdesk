// Somebody typed the server's name in the Windows app and signed in: the app then asks for a connection for its PC.
import { call, read, session } from "./api";
import { hearFromHost, sendToHost } from "./bridge";
import { failText } from "./crash";
import { readDevices } from "./data";
import { shortName } from "./devices";

async function connection(wanted: string): Promise<string> {
  if (!(await session()).vpn_ready) throw new Error("Your server has no VPN yet. Set it up on its page first.");
  const taken = new Set((await readDevices()).map((d) => d.name.toLowerCase()));
  const base = shortName(wanted) || "pc";
  let name = base;
  for (let i = 2; taken.has(name.toLowerCase()); i++) name = `${base.slice(0, 14 - String(i).length)}-${i}`;
  const made = await call<{ name: string }>("clients.add", { name, profile: "full", expiry: "never" });
  return (await read<{ config: string }>("clients.get_config", { name: made.name })).config;
}

/** Answers the app from now on. Returns a stop function. */
export function giveThisPC(): () => void {
  let busy = false;
  return hearFromHost((m) => {
    const name = (m as { device?: unknown }).device;
    if (typeof name !== "string" || busy) return;
    busy = true;
    void connection(name)
      .then((conf) => sendToHost({ action: "device", conf }), (e) => sendToHost({ action: "device", error: failText(e).slice(0, 300) }))
      .finally(() => (busy = false));
  });
}
