// File-browser dialogs for editing, facts, sharing and previews.
import { Download } from "lucide-preact";
import { Fragment } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { bytes } from "../../format";
import { errMessage, op } from "../network/common";
import { Preview } from "./explorer";
import { changed, copyText, count, fileUrl, parentOf, saveFile, type Picked, type Spot, useSize } from "./ops";
import { editable, photo, readable, typeOf, type Item } from "./browser-core";
import { fetchRaw } from "../../api";

export function Facts({ spot, title, items }: { spot: Spot; title: string; items: Item[] }) {
  const single = items.length === 1 ? items[0] : null;
  const one = single && !single.dir ? single : null;
  const measure = !one && items.some((i) => i.dir);
  return (
    <dl>
      <dt>Type</dt><dd>{items.length === 1 ? typeOf(items[0]) : `${items.filter((i) => i.dir).length} folders, ${items.filter((i) => !i.dir).length} files`}</dd>
      {measure ? <Measured from={{ ...spot, items: items.map((i) => i.id) }} /> : <><dt>Size</dt><dd>{bytes(items.reduce((n, i) => n + i.size, 0))}</dd></>}
      {one && <><dt>Modified</dt><dd>{one.modified ? new Date(one.modified).toLocaleString() : "Unknown"}</dd></>}
      <dt>Where</dt><dd>{spot.kind === "sftp" ? parentOf(items[0].id) : `${title}/${parentOf(items[0].id)}`}</dd>
      {single?.link && <><dt>Points to</dt><dd>{single.link}</dd></>}
      {single?.mode && <><dt>Permissions</dt><dd>{single.mode}</dd><dt>Owner</dt><dd>{single.owner}</dd></>}
      {one && spot.kind === "s3" && <Meta cid={spot.cid} bucket={spot.bucket} id={one.id} />}
    </dl>
  );
}

export function Measured({ from }: { from: Picked }) {
  const { size, error } = useSize(from);
  return (
    <>
      <dt>Holds</dt><dd>{error || (size ? count(size.files, "file") : "Counting…")}</dd>
      <dt>Size</dt><dd>{size ? bytes(size.bytes) : error ? "Unknown" : "Counting…"}</dd>
    </>
  );
}

export function Meta({ cid, bucket, id }: { cid: string; bucket: string; id: string }) {
  const [d, setD] = useState<{ content_type: string; storage_class: string; etag: string; metadata: Record<string, string> } | null>(null);
  useEffect(() => {
    let live = true;
    setD(null);
    op<NonNullable<typeof d>>("s3.object_meta", { cid, bucket, key: id }, true).then((r) => live && setD(r), () => {}); // extra details only: the rest of the file's facts stay
    return () => void (live = false);
  }, [cid, bucket, id]);
  if (!d) return null;
  return (
    <>
      <dt>Content</dt><dd>{d.content_type}</dd>
      <dt>Storage class</dt><dd>{d.storage_class}</dd>
      <dt>ETag</dt><dd>{d.etag}</dd>
      {Object.entries(d.metadata ?? {}).map(([k, v]) => <Fragment key={k}><dt>{k}</dt><dd>{v}</dd></Fragment>)}
    </>
  );
}

export function Viewer({ items, first, srcOf, save, edit }: { items: Item[]; first: Item; srcOf: (i: Item) => string; save: (i: Item) => void; edit: (i: Item) => void }) {
  const [n, setN] = useState(Math.max(0, items.findIndex((i) => i.id === first.id)));
  const i = items[n] ?? first;
  const step = (d: number) => setN((x) => Math.max(0, Math.min(items.length - 1, x + d)));
  useEffect(() => {
    const on = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (/^(INPUT|TEXTAREA|SELECT)$/.test(target?.tagName || "") || target?.isContentEditable) return;
      if (e.key === "ArrowRight") {
        e.preventDefault();
        step(1);
      } else if (e.key === "ArrowLeft") {
        e.preventDefault();
        step(-1);
      }
    };
    addEventListener("keydown", on);
    return () => removeEventListener("keydown", on);
  }, [items.length]);
  return (
    <div class="fm-view">
      {items.length > 1 && <p><strong>{i.name}</strong> · {n + 1} of {items.length}</p>}
      {photo(i.name) && i.size > 25 * 1024 * 1024 ? <p>This picture is over 25 MB, so download it to see it.</p> : readable(i.name) ? <Preview key={i.id} url={srcOf(i)} name={i.name} /> : <p>{typeOf(i)}, {bytes(i.size)}. This kind of file can't be shown here, so download it to open it.</p>}
      <div class="btn-row">
        <button type="button" class="btn" onClick={() => save(i)}><Download size={16} aria-hidden="true" /> Download</button>
        {editable(i) && <button type="button" class="btn secondary" onClick={() => edit(i)}>Edit</button>}
        {items.length > 1 && (
          <>
            <button type="button" class="btn secondary" disabled={!n} onClick={() => step(-1)}>Previous</button>
            <button type="button" class="btn secondary" disabled={n >= items.length - 1} onClick={() => step(1)}>Next</button>
          </>
        )}
      </div>
    </div>
  );
}

/** Change a small text file in the page. */
export function Editor({ spot, item, close, setLocked }: { spot: Spot; item: Item; close: () => void; setLocked: (on: boolean) => void }) {
  const [was, setWas] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const text = useRef<HTMLTextAreaElement>(null);
  useEffect(() => {
    void (async () => {
      try {
        const t = await fetchRaw(fileUrl(spot, item.id, "preview"), {}, (r) => r.text());
        // Saving a file that isn't UTF-8 would damage it.
        if (/[\uFFFD\0]/.test(t)) throw new Error("This file isn't plain UTF-8 text, so it can't be edited here.");
        setWas(t);
      } catch (e) {
        setError(errMessage(e));
      }
    })();
  }, []);
  async function store() {
    setBusy(true);
    setError("");
    // A text box turns Windows line ends into plain ones: put them back as they were.
    const now = text.current!.value;
    try {
      await saveFile({ ...spot, prefix: parentOf(item.id) }, item.name, was!.includes("\r\n") ? now.replace(/\r?\n/g, "\r\n") : now);
      close();
    } catch (e) {
      setError(errMessage(e));
      setBusy(false);
    }
  }
  return (
    <div class="fm-view">
      {was == null && !error && <p role="status">Opening the file…</p>}
      {/* Once the text differs, only Save or Cancel closes the window. A text box has plain line ends. */}
      {was != null && <textarea ref={text} class="fm-edit" aria-label={`Text of ${item.name}`} spellcheck={false} defaultValue={was} onInput={(e) => setLocked(e.currentTarget.value !== was.replace(/\r\n?/g, "\n"))} />}
      {error && <p class="error" role="alert">{error}</p>}
      <div class="btn-row">
        {was != null && <button type="button" class="btn" disabled={busy} onClick={() => void store()}>{busy ? "Saving…" : "Save"}</button>}
        <button type="button" class="btn secondary" disabled={busy} onClick={close}>{was == null ? "Close" : "Cancel"}</button>
      </div>
    </div>
  );
}

export function Mode({ cid, item, close }: { cid: string; item: Item; close: () => void }) {
  const [mode, setMode] = useState(item.mode ?? "");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function store(e: Event) {
    e.preventDefault();
    setBusy(true);
    try {
      await op("sftp.chmod", { cid, path: item.id.replace(/\/$/, ""), mode });
      changed();
      close();
    } catch (err) {
      setError(errMessage(err));
      setBusy(false);
    }
  }
  return (
    <form onSubmit={store}>
      <p>Who may read, write and run it, as an octal number: 0644 for a normal file, 0755 for a folder or program.</p>
      <label class="field"><span>Permissions</span><input class="mono" value={mode} onInput={(e) => setMode(e.currentTarget.value.trim())} inputMode="numeric" /></label>
      {error && <p class="error" role="alert">{error}</p>}
      <div class="btn-row">
        <button type="submit" class="btn" disabled={busy || !/^[0-7]{3,4}$/.test(mode) || mode === item.mode}>{busy ? "Saving…" : "Save"}</button>
        <button type="button" class="btn secondary" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function Share({ cid, bucket, item }: { cid: string; bucket: string; item: string }) {
  const [expires, setExpires] = useState("3600");
  const [url, setUrl] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const field = useRef<HTMLInputElement>(null);
  async function make() {
    if (busy) return;
    setBusy(true);
    setNote("");
    try {
      setUrl((await op<{ url: string }>("s3.presign", { cid, bucket, key: item, expires })).url);
    } catch (e) {
      setNote(errMessage(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <p>Anyone with the link can download this one file until it runs out. They must be able to reach the S3 server.</p>
      <label class="field"><span>Works for</span>
        <select value={expires} onChange={(e) => (setExpires(e.currentTarget.value), setUrl(""))}>
          <option value="3600">1 hour</option><option value="86400">1 day</option><option value="604800">7 days</option>
        </select>
      </label>
      {url && <input ref={field} class="mono" readOnly aria-label="Link" value={url} onFocus={(e) => e.currentTarget.select()} />}
      {note && <p role="status">{note}</p>}
      <div class="btn-row">
        {url ? (
          <button type="button" class="btn" onClick={() => void copyText(url).then((ok) => (ok ? setNote("Copied.") : (field.current?.select(), setNote("Select the link and copy it."))))}>Copy link</button>
        ) : (
          <button type="button" class="btn" disabled={busy} onClick={() => void make()}>{busy ? "Making…" : "Make the link"}</button>
        )}
      </div>
    </>
  );
}
