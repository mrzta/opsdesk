// The website's first-time VPN setup, in the app. No "Sign out": the app may not open /logout.
import { SetupView } from "../src/views/setup";
import "./web-styles";
import "./web.css";
import "./setup.css";

export function SetupPage() {
  return <div class="dk-main web dk-web dk-setup"><SetupView user="" csrf="" /></div>;
}
