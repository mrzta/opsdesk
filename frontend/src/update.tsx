// The Windows or Android app's own update: the app checks and installs, this only asks and shows the answer.
import { useEffect, useState } from "preact/hooks";
import { hasHost, hearFromHost, sendToHost } from "./bridge";

type Update = { version: string; state: string; next: string; text: string };

export function AppUpdate() {
  const [u, setU] = useState<Update | null>(null);
  useEffect(() => {
    if (!hasHost()) return;
    const stop = hearFromHost((m) => {
      const got = (m as { update?: Update }).update;
      if (got) setU(got);
    });
    sendToHost({ action: "update", do: "state" });
    return stop;
  }, []);
  if (!u) return null;
  if (u.state === "getting" || u.state === "installing") return <p class="notice" role="status">{u.state === "getting" ? "Downloading the new app…" : "Installing the new app…"}</p>;
  if (u.next)
    return (
      <p class="notice" role="status">
        Version {u.next} of the app is ready. {u.state === "error" || u.state === "waiting" ? u.text : ""}
        <button type="button" class="btn" onClick={() => sendToHost({ action: "update", do: "install" })}>Update</button>
      </p>
    );
  return null;
}
