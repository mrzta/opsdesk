// One S3 bucket with file, version and lifecycle controls.
import { useState } from "preact/hooks";
import { read } from "../../api";
import { navigate, useLocation } from "../../router";
import { op } from "../network/common";
import { Ask, Status, Trail, useLoader, usePartAction } from "../settings/common";
import { bytes } from "../../format";
import { Skeleton, currentInView } from "../../ui";
import { FileBrowser } from "./browser";
import { S3Versions } from "./s3-versions";
import { base, bucketHref, enc, type KeyRow, type S3BucketView } from "./s3-data";

export function KeyRowView({ k, cid, onRevoked }: { k: KeyRow; cid: string; onRevoked: () => Promise<void> }) {
  const act = usePartAction(onRevoked);
  const [confirmText, setConfirmText] = useState("");
  async function revoke() {
    const r = await act.run(
      () => op("s3.key_revoke", { cid, access_key: k.access_key, confirm: confirmText }),
      () => "Key revoked. Anything using it stops working now.",
    );
    if (r) setConfirmText("");
  }
  return (
    <li class="row">
      <span class="who">
        <strong>{k.name || "unnamed"}</strong>
        <span class="sub">
          <span class="mono">{k.access_key}</span>
          {k.description && <span> · {k.description}</span>}
          {!k.enabled && <span> · disabled</span>}
        </span>
      </span>
      <div class="stack">
        <Ask
          label="Revoke"
          title={`Revoke ${k.name || "this key"}?`}
          confirmLabel="Revoke"
          busy={act.busy}
          disabled={confirmText !== "revoke"}
          secondary
          onConfirm={revoke}
        >
          <p>Anything using this key stops working now.</p>
          <label class="field">
            <span>
              Type <strong>revoke</strong> to confirm
            </span>
            <input
              class="mono"
              value={confirmText}
              onInput={(e) => setConfirmText(e.currentTarget.value)}
              autoComplete="off"
              placeholder="revoke"
            />
          </label>
        </Ask>
        <Status error={act.error} note={act.note} />
      </div>
    </li>
  );
}

export function BucketTabs({ cid, bucket, tab }: { cid: string; bucket: string; tab: string }) {
  return (
    <nav class="seg" ref={currentInView} aria-label="Bucket sections">
      {[["files", "Files"], ["versions", "Versions"], ["rules", "Lifecycle"], ["settings", "Settings"]].map(([key, label]) => (
        <a key={key} href={bucketHref(cid, bucket, key === "files" ? {} : { tab: key })} aria-current={tab === key ? "page" : undefined}>{label}</a>
      ))}
    </nav>
  );
}

export function S3Bucket({ cid, bucket }: { cid: string; bucket: string }) {
  const tab = useLocation().search.get("tab") || "files";
  if (tab === "files") return <FileBrowser spot={{ kind: "s3", cid, bucket }} title={bucket} home={{ href: `/app/files/s3/${encodeURIComponent(cid)}`, label: "Cloud storage" }} tabs={<BucketTabs cid={cid} bucket={bucket} tab={tab} />} />;
  return <S3Admin cid={cid} bucket={bucket} />;
}

export function S3Admin({ cid, bucket }: { cid: string; bucket: string }) {
  const { search } = useLocation();
  const tab = search.get("tab") || "files";
  const prefix = search.get("prefix") || "";
  const usage = search.get("usage") === "1";
  const { data, error, reload } = useLoader<S3BucketView>(
    () => read("s3.bucket", { cid, bucket, tab, prefix, include_usage: usage }),
    [cid, bucket, tab, prefix, usage],
  );
  const act = usePartAction(reload);
  const [ruleId, setRuleId] = useState("");
  const [rulePrefix, setRulePrefix] = useState("");
  const [expireDays, setExpireDays] = useState("");
  const [noncurrentDays, setNoncurrentDays] = useState("");
  const [abortDays, setAbortDays] = useState("");
  const [bucketConfirm, setBucketConfirm] = useState("");


  async function saveRule(e: Event) {
    e.preventDefault();
    const r = await act.run(
      () =>
        op("s3.rule_save", {
          cid,
          bucket,
          rule_id: ruleId,
          prefix: rulePrefix,
          expire_days: expireDays,
          noncurrent_days: noncurrentDays,
          abort_days: abortDays,
        }),
      () => "Rule saved.",
    );
    if (r) {
      setRuleId("");
      setRulePrefix("");
      setExpireDays("");
      setNoncurrentDays("");
      setAbortDays("");
    }
  }

  async function toggleVersioning(enabled: boolean) {
    await act.run(
      () => op("s3.versioning_set", { cid, bucket, enabled }),
      () => (enabled ? "Versioning turned on." : "Versioning paused."),
    );
  }

  async function deleteBucket() {
    const r = await act.run(
      () => op("s3.bucket_delete", { cid, bucket, confirm: bucketConfirm }),
      () => `Bucket ${bucket} deleted.`,
    );
    if (r) navigate(`${base}/${enc(cid)}`);
  }

  const enabledVersioning = data?.versioning === "Enabled";

  return (
    <div class="s3-page">
      <Trail
        here={bucket}
        parent={[
          { href: "/app/files", label: "Files" },
          { href: base, label: "Cloud storage" },
          { href: `${base}/${enc(cid)}`, label: data?.conn.name ?? "connection" },
        ]}
      />
      <h1 class="mono">{bucket}</h1>
      <BucketTabs cid={cid} bucket={bucket} tab={tab} />
      {error && <p class="error" role="alert">{error}</p>}
      {act.error && <p class="error" role="alert">{act.error}</p>}
      {act.note && <p class="ok-note" role="status">{act.note}</p>}
      {!data && !error && <Skeleton />}
      {data && data.error && <p class="error" role="alert">{data.error}</p>}

      {data && !data.error && tab === "versions" && <S3Versions cid={cid} bucket={bucket} prefix={prefix} />}

      {data && !data.error && tab === "rules" && (
        <>
          <section aria-labelledby="s3-rules">
            <h2 id="s3-rules">Lifecycle rules</h2>
            <p class="muted">Lifecycle rules run on the S3 server itself: they delete files once they are old enough.</p>
            {data.rules.length === 0 ? (
              <p class="muted">No rules: files stay until someone deletes them.</p>
            ) : (
              <ul class="list" aria-label="Lifecycle rules">
                {data.rules.map((r) => (
                  <li class="row" key={r.id}>
                    <span class="who">
                      <strong>
                        {r.id} {!r.enabled && <span class="pill tone-idle">off</span>}
                      </strong>
                      <span class="sub">
                        {r.prefix ? `files under ${r.prefix}` : "whole bucket"}
                        {r.expire_days ? ` · delete after ${r.expire_days} days` : ""}
                        {r.noncurrent_days ? ` · old versions after ${r.noncurrent_days} days` : ""}
                        {r.abort_days ? ` · unfinished uploads after ${r.abort_days} days` : ""}
                      </span>
                    </span>
                    <Ask
                      label="Delete"
                      title={`Delete rule ${r.id}?`}
                      confirmLabel="Delete"
                      busy={act.busy}
                      secondary
                      onConfirm={async () => {
                        await act.run(
                          () => op("s3.rule_delete", { cid, bucket, rule_id: r.id }),
                          () => `Rule ${r.id} deleted.`,
                        );
                      }}
                    >
                      Files are no longer expired by this rule.
                    </Ask>
                  </li>
                ))}
              </ul>
            )}
          </section>
          <section aria-labelledby="s3-add-rule" data-plus="Lifecycle rule">
            <h2 id="s3-add-rule">Add a rule</h2>
            <form class="net-form" onSubmit={saveRule}>
              <label class="field">
                <span>Name</span>
                <input id="s3-rule-id" class="mono" value={ruleId} onInput={(e) => setRuleId(e.currentTarget.value)} placeholder="expire-old" />
              </label>
              <label class="field">
                <span>Only files under (optional)</span>
                <input id="s3-rule-prefix" class="mono" value={rulePrefix} onInput={(e) => setRulePrefix(e.currentTarget.value)} placeholder="logs/" />
              </label>
              <label class="field">
                <span>Delete files after (days)</span>
                <input id="s3-rule-expire" inputMode="numeric" value={expireDays} onInput={(e) => setExpireDays(e.currentTarget.value)} placeholder="90" />
              </label>
              <label class="field">
                <span>Delete old versions after (days)</span>
                <input
                  id="s3-rule-noncurrent"
                  inputMode="numeric"
                  value={noncurrentDays}
                  onInput={(e) => setNoncurrentDays(e.currentTarget.value)}
                  placeholder={data.versioning === "Enabled" ? "30" : "needs versioning"}
                />
              </label>
              <label class="field">
                <span>Clean unfinished uploads after (days)</span>
                <input id="s3-rule-abort" inputMode="numeric" value={abortDays} onInput={(e) => setAbortDays(e.currentTarget.value)} placeholder="7" />
              </label>
              <div class="btn-row">
                <button class="btn secondary" type="submit" disabled={act.busy || !(expireDays || noncurrentDays || abortDays)}>
                  Save rule
                </button>
              </div>
            </form>
          </section>
        </>
      )}

      {data && !data.error && tab === "settings" && (
        <>
          <section aria-labelledby="s3-settings">
            <h2 id="s3-settings">Bucket settings</h2>
            <dl>
              <dt>Versioning</dt>
              <dd>
                {data.versioning === "Enabled"
                  ? "On: overwritten and deleted files are kept as old versions"
                  : data.versioning === "Suspended"
                    ? "Paused"
                    : "Off"}
              </dd>
              <dt>Size</dt>
              <dd>
                {data.usage ? (
                  <>
                    {data.usage[0]} file{data.usage[0] === 1 ? "" : "s"} · {bytes(data.usage[1])}
                    {!data.usage[2] && " (first 100 000 counted)"}
                  </>
                ) : (
                  <a class="btn-link" href={`${bucketHref(cid, bucket, { tab: "settings" })}&usage=1`}>
                    Count now
                  </a>
                )}
              </dd>
            </dl>
            <div class="btn-row">
              <button
                type="button"
                class="btn secondary"
                disabled={act.busy}
                onClick={() => void toggleVersioning(!enabledVersioning)}
              >
                {enabledVersioning ? "Pause versioning" : "Turn versioning on"}
              </button>
            </div>
          </section>
          <section aria-labelledby="s3-delete-bucket">
            <h2 id="s3-delete-bucket">Delete bucket</h2>
            <Ask
              label={`Delete ${bucket}`}
              title={`Delete bucket ${bucket}?`}
              confirmLabel="Delete bucket"
              busy={act.busy}
              disabled={bucketConfirm !== bucket}
              secondary
              onConfirm={deleteBucket}
            >
              <p>Only an empty bucket can be deleted. Files and lifecycle rules must go first.</p>
              <label class="field">
                <span>
                  Type <strong>{bucket}</strong> to confirm
                </span>
                <input
                  class="mono"
                  value={bucketConfirm}
                  onInput={(e) => setBucketConfirm(e.currentTarget.value)}
                  autoComplete="off"
                  placeholder={bucket}
                />
              </label>
            </Ask>
          </section>
        </>
      )}
    </div>
  );
}


