// S3 object version restore and delete controls.
import { useEffect, useRef, useState } from "preact/hooks";
import { read } from "../../api";
import { op } from "../network/common";
import { useLoader, usePartAction } from "../settings/common";
import { bytes } from "../../format";
import { Skeleton } from "../../ui";
import { s3Date, type VersionRow } from "./s3-data";

export function S3Versions({ cid, bucket, prefix }: { cid: string; bucket: string; prefix: string }) {
  const { data, error, reload } = useLoader<{ versions: VersionRow[] }>(
    () => read("s3.versions", { cid, bucket, prefix }),
    [cid, bucket, prefix],
  );
  const act = usePartAction(reload);
  const [confirm, setConfirm] = useState("");
  const [target, setTarget] = useState<VersionRow | null>(null);
  const confirmBox = useRef<HTMLFormElement>(null);
  useEffect(() => {
    // On a phone the question is below a long list: bring it into view after tapping Delete.
    if (target && window.matchMedia("(max-width: 600px)").matches) {
      confirmBox.current?.scrollIntoView({ block: "nearest" });
    }
  }, [target]);
  async function remove() {
    if (!target) return;
    const r = await act.run(
      () => op("s3.version_delete", { cid, bucket, key: target.key, version_id: target.version_id, confirm }),
      () => `Deleted version of ${target.key}.`,
    );
    if (r) {
      setTarget(null);
      setConfirm("");
    }
  }
  return (
    <section class="s3-page s3-versions" aria-labelledby="s3-versions">
      <h2 id="s3-versions">Versions</h2>
      <p class="muted">Old versions exist when versioning is on. Delete one to remove it permanently.</p>
      {error && <p class="error" role="alert">{error}</p>}
      {act.error && <p class="error" role="alert">{act.error}</p>}
      {act.note && <p class="ok-note" role="status">{act.note}</p>}
      {!data && !error && <Skeleton />}
      {data && data.versions.length === 0 && <p class="muted">No versions.</p>}
      {data && data.versions.length > 0 && (
        <ul class="list" aria-label="Object versions">
          {data.versions.map((v) => (
            <li class="row" key={`${v.key}:${v.version_id}`}>
              <span class="who">
                <strong class="mono">{v.key}</strong>
                <span class="sub">
                  {v.version_id || "null"} · {bytes(v.size)} · {s3Date(v.last_modified)}
                  {v.is_latest ? " · latest" : ""}
                  {v.delete_marker ? " · delete marker" : ""}
                </span>
              </span>
              <button type="button" class="btn-link" onClick={() => { setTarget(v); setConfirm(""); }}>Delete</button>
            </li>
          ))}
        </ul>
      )}
      {target && (
        <form ref={confirmBox} class="confirm" onSubmit={(e) => { e.preventDefault(); void remove(); }}>
          <strong>Delete version {target.version_id || "null"} of {target.key}?</strong>
          <label class="field">
            <span>Type delete to confirm</span>
            <input class="mono" value={confirm} onInput={(e) => setConfirm(e.currentTarget.value)} autoComplete="off" placeholder="delete" />
          </label>
          <div class="btn-row">
            <button class="btn danger" type="submit" disabled={act.busy || confirm !== "delete"}>Delete version</button>
            <button class="btn secondary" type="button" onClick={() => setTarget(null)}>Cancel</button>
          </div>
        </form>
      )}
    </section>
  );
}
