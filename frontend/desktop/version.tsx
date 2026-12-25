// The app's own version and update, at the foot of the sidebar. The Windows program does the
// checking and installing; this only asks for it and shows what it answers.
import { useEffect, useState } from "preact/hooks";
import { RefreshCw } from "lucide-preact";
import { hasHost, hearFromHost, sendToHost } from "./bridge";

type Update = { version: string; state: string; next: string; text: string };

const ask = (what: "state" | "check" | "install") => sendToHost({ action: "update", do: what });

export function Version() {
  const [u, setUpdate] = useState<Update | null>(null);
  useEffect(() => {
    if (!hasHost()) return;
    const stop = hearFromHost((message) => {
      const got = (message as { update?: Update }).update;
      if (got) setUpdate(got);
    });
    ask("state");
    return stop;
  }, []);
  if (!u) return null;
  const working = u.state === "checking" || u.state === "getting" || u.state === "installing";
  const said = u.state === "checking" ? "Checking…"
    : u.state === "getting" ? "Downloading…"
    : u.state === "installing" ? "Installing…"
    : u.state === "latest" ? "Up to date"
    : u.state === "error" || u.state === "waiting" ? u.text
    : "";
  return (
    <div class="dk-version" data-stay>
      <div class="dk-verrow">
        <span class="dk-label">App version {u.version}</span>
        {u.state !== "off" && !u.next && (
          <button type="button" class="dk-add" disabled={working} title="Check for updates" aria-label="Check for updates" onClick={() => ask("check")}>
            <RefreshCw size={14} aria-hidden="true" />
          </button>
        )}
      </div>
      <p role="status" class={u.state === "error" ? "dk-err" : undefined}>{said}</p>
      {u.next && !working && (
        <button type="button" class="dk-btn" onClick={() => ask("install")}>Update to {u.next}</button>
      )}
    </div>
  );
}
