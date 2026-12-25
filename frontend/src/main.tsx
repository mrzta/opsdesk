import { render } from "preact";
import "./schemes.css";
import { App } from "./app";
import { Boundary } from "./boundary";
import { startCrashReports } from "./crash";
// The pages' own styles come first and all at once, whichever page is opened first: the order decides
// which rule wins, and pages themselves are loaded later (lazy.tsx).
import "./views/proxmox/proxmox.css";
import "./views/files/explorer.css";
import "./views/files/fm.css";
import "./views/security/security.css";
import "./views/network/domains/domains.css";
import "./views/network/online.css";
import "./views/backups/backups.css";
import "./style.css";
import "./theme.css";
import "./ui.css";
import "./board.css";
import "./progress.css";
import "./depth.css";
import "./keys.css";
import "./views/updates/updates.css";
import "./views/updates/overview.css";
import "./views/dash/carousel.css";
import "./hover.css";

startCrashReports();
// The last resort: if even the frame fails, a message with Reload rather than a blank page.
render(<Boundary name="app"><App /></Boundary>, document.getElementById("root")!);
