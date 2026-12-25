// The stacks OpsDesk makes, in the web interface: the Windows app's own screen, with the few styles it
// takes from that app's sheets (made.css).
import { Screen } from "../../../desktop/screens/stacks";
import "./made.css";

export function MadeStacks({ path }: { path: string }) {
  return (
    <div class="made-stacks">
      <Screen path={path.replace("/apps/made", "/stacks")} turning={false} />
    </div>
  );
}
