// The server, the exit nodes and the local network: three of the VPN server's parts, each with its own address.
import { ExitsView } from "./exits";
import { LanView } from "./lan";
import { VpnView } from "./vpn";
import { VpnHead } from "./vpn-head";

export function VpnPage({ section }: { section: string }) {
  const part = section === "exits" ? "Exits" : section === "lan" ? "LAN" : "Server";
  return (
    <div class="board vpn-page">
      <VpnHead on={part} />
      <div class="vpn-part">{part === "Exits" ? <ExitsView /> : part === "LAN" ? <LanView /> : <VpnView />}</div>
    </div>
  );
}
