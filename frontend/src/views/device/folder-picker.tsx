// Pick a folder on a managed server: a window that shows one folder at a time.
import { ArrowUp, Folder } from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { ask } from "../../modal";
import { errMessage } from "../network/common";

type Listing = { path: string; dirs: { path: string }[]; truncated?: boolean };

const parent = (p: string) => p.replace(/\/+$/, "").replace(/\/[^/]*$/, "") || "/";

function Picker({ host, start, close }: { host: string; start: string; close: (path?: string) => void }) {
  const [path, setPath] = useState(start.startsWith("/") ? start : "/");
  const [data, setData] = useState<Listing | null>(null);
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  useEffect(() => {
    let stop = false;
    setData(null);
    setError("");
    read<{ data: Listing }>("mounts.browse", { host, path }).then(
      (r) => !stop && setData(r.data),
      (e) => {
        if (stop) return;
        const msg = errMessage(e);
        // A folder that is not there yet: show the closest one that is.
        if (/no such folder/.test(msg) && path !== "/") {
          setNote((n) => n || `${path} doesn't exist yet, so this starts higher up.`);
          setPath(parent(path));
        } else setError(msg);
      },
    );
    return () => void (stop = true);
  }, [path]);
  const go = (p: string) => (setNote(""), setPath(p));
  return (
    <>
      <div class="pick-at">
        <button type="button" class="xbtn icon" aria-label="Up one folder" disabled={path === "/"} onClick={() => go(parent(path))}><ArrowUp size={18} aria-hidden="true" /></button>
        <span class="mono">{path}</span>
      </div>
      {note && <p class="muted">{note}</p>}
      {error && <p class="error" role="alert">{error}</p>}
      <div class="pick-list" aria-busy={!data && !error}>
        {!data && !error && <p class="muted">Reading the folder…</p>}
        {data && !data.dirs.length && <p class="muted">No folders in here.</p>}
        {data?.dirs.map((d) => (
          <button type="button" key={d.path} onClick={() => go(d.path)}>
            <Folder size={18} aria-hidden="true" />
            <span>{d.path.slice(d.path.lastIndexOf("/") + 1)}</span>
          </button>
        ))}
        {data?.truncated && <p class="muted">There are more folders than fit here. Type the path instead.</p>}
      </div>
      <div class="btn-row">
        <button type="button" class="btn" disabled={path === "/" || !data} onClick={() => close(path)}>Use this folder</button>
        <button type="button" class="btn secondary" onClick={() => close()}>Cancel</button>
      </div>
    </>
  );
}

export function pickFolder(host: string, name: string, start: string): Promise<string | undefined> {
  return ask<string>(`Choose a folder on ${name}`, (close) => <Picker host={host} start={start.trim() || "/"} close={close} />);
}
