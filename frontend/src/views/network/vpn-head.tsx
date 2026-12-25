// The top of every VPN page, on the website and in the Windows app: "VPN", whether it runs, and the
// seven parts as tabs.
import type { ComponentChildren } from "preact";
import { PageHead } from "../../page-head";
import { useNetwork } from "../../store";
import { vpnAnswer } from "../../vpn-state";
import { PARTS } from "./common";
import "./vpn.css";

const RUNS: Record<string, string> = { up: "Running", down: "Not running", partial: "Needs a look", unknown: "State unknown" };

export function VpnHead({ on, actions }: { on: (typeof PARTS)[number][1]; actions?: ComponentChildren }) {
  const { network: n, error, timedOut } = useNetwork();
  const answer = vpnAnswer(n, error, "page", { timedOut });
  let status = "";
  if (n) {
    const devices = n.vpn.peers_total ? answer.devices : "no devices yet";
    status = `${RUNS[n.vpn.state.key] ?? RUNS.unknown}, ${devices}`;
    if (on === "Server" && n.vpn.port) status += `, UDP port ${n.vpn.port}`;
  } else if (error || timedOut) status = answer.title;
  return (
    <PageHead
      title="VPN"
      status={status}
      tone={status && (answer.tone === "warn" || answer.tone === "bad") ? answer.tone : undefined}
      actions={actions}
      tabs={PARTS.map(([key, label]) => ({ label, href: `/app/network${key && `/${key}`}`, on: label === on }))}
    />
  );
}
