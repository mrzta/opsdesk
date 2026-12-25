import { DomainsView } from "../../../src/views/network/domains";
import { decode } from "../../../src/router";
import { DnsScreen } from "./dns";
import { OnlineScreen } from "./online";
import "./domains.css";
import "./phone-domains.css";

export function Screen({ path }: { path: string }) {
  if (path === "/network/dns" || path.startsWith("/network/dns/")) return <DnsScreen />;
  if (path === "/network/domains/online" || path.startsWith("/network/domains/online/")) return <OnlineScreen />;
  // Domains is the website's own view.
  const [, , name = "", tab = ""] = path.split("/").filter(Boolean);
  return <div class="web"><DomainsView name={decode(name)} tab={tab} /></div>;
}
