// Security: what to fix first, every server's check-up, known weaknesses, blocked addresses and how
// OpsDesk itself is confined. How you sign in stays in Settings.
import { HardeningSection } from "../settings/security-hardening";
import { Outstanding } from "../updates/cves";
import "../updates/overview.css";
import { SecurityIndexView } from ".";

export function SecurityPage() {
  return (
    <div class="board">
      <SecurityIndexView />
      <Outstanding />
      <HardeningSection />
    </div>
  );
}
