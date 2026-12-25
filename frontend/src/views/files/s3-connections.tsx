// One cloud (S3) store: its buckets, access keys and connection.
import { useState } from "preact/hooks";
import { read } from "../../api";
import { navigate } from "../../router";
import { op } from "../network/common";
import { Ask, Status, Trail, useLoader, usePartAction } from "../settings/common";
import { Empty, Skeleton } from "../../ui";
import { storesChanged } from "./connect";
import { base, bucketHref, s3Date, versioningLabel, type CreatedKey, type S3ConnView } from "./s3-data";
import { KeyRowView } from "./s3-bucket";

export function S3Conn({ cid }: { cid: string }) {
  const { data, error, reload } = useLoader<S3ConnView>(() => read("s3.conn", { cid }), [cid]);
  const act = usePartAction(reload);
  const [createdKey, setCreatedKey] = useState<CreatedKey | null>(null);
  const [bucketName, setBucketName] = useState("");
  const [versioning, setVersioning] = useState(false);
  const [keyName, setKeyName] = useState("");
  const [keyBuckets, setKeyBuckets] = useState<string[]>([]);
  const [readOnly, setReadOnly] = useState(false);

  const toggleBucket = (name: string, on: boolean) =>
    setKeyBuckets(on ? [...keyBuckets, name] : keyBuckets.filter((b) => b !== name));

  async function createBucket(e: Event) {
    e.preventDefault();
    const r = await act.run(
      () => op<{ cid: string; bucket: string }>("s3.bucket_create", { cid, name: bucketName, versioning }),
      (res) => `Bucket ${res.bucket} created.`,
    );
    if (r) {
      setBucketName("");
      setVersioning(false);
      navigate(bucketHref(cid, r.bucket));
    }
  }

  async function createKey(e: Event) {
    e.preventDefault();
    const r = await act.run(
      () =>
        op<CreatedKey>("s3.key_create", {
          cid,
          name: keyName,
          buckets: keyBuckets,
          read_only: readOnly,
        }),
      () => "Key created.",
    );
    if (r) {
      setCreatedKey(r);
      setKeyName("");
      setKeyBuckets([]);
      setReadOnly(false);
    }
  }

  async function forget() {
    const r = await act.run(() => op("s3.forget", { cid }), () => "Connection forgotten.");
    if (!r) return;
    storesChanged();
    navigate(base);
  }

  return (
    <div class="s3-page">
      <Trail
        here={data?.conn.name ?? "Cloud storage"}
        parent={[
          { href: "/app/files", label: "Files" },
          { href: base, label: "Cloud storage" },
        ]}
      />
      {error && <p class="error" role="alert">{error}</p>}
      {!data && !error && <Skeleton />}
      {data && (
        <>
          <h1>{data.conn.name}</h1>
          <p class="sub"><span class="mono">{data.conn.endpoint}</span> · S3</p>
          <Status error={act.error} note={act.note} />

          {createdKey && (
            <section class="secret" aria-label="New access key">
              <strong>Copy the secret now: it is shown only once</strong>
              <p class="muted">OpsDesk doesn't keep it.</p>
              <dl>
                <dt>Endpoint</dt>
                <dd class="mono">{data.conn.endpoint}</dd>
                <dt>Access key</dt>
                <dd class="mono">{createdKey.creds.access_key}</dd>
                <dt>Secret key</dt>
                <dd class="mono">{createdKey.creds.secret_key}</dd>
                <dt>Can use</dt>
                <dd>
                  {createdKey.buckets.join(", ")} · {createdKey.read_only ? "read only" : "read and write"}
                </dd>
              </dl>
              <div class="btn-row">
                <button type="button" class="btn secondary" onClick={() => setCreatedKey(null)}>
                  I have saved it
                </button>
              </div>
            </section>
          )}

          {data.error && <p class="error" role="alert">{data.error}</p>}
          {!data.error && (
            <section aria-labelledby="s3-buckets">
              <h2 id="s3-buckets">Buckets</h2>
              {data.buckets.length === 0 ? (
                <Empty title="No buckets yet">A bucket holds your files: create the first one below.</Empty>
              ) : (
                <ul class="list" aria-label="Buckets">
                  {data.buckets.map((b) => (
                    <li key={b.name}>
                      <a class="row" href={bucketHref(cid, b.name)}>
                        <span class="who">
                          <strong class="mono">{b.name}</strong>
                          <span class="sub">
                            versioning {versioningLabel(b.versioning)} · {b.rules} lifecycle rule{b.rules === 1 ? "" : "s"}
                            {b.created ? ` · created ${s3Date(b.created).split(",")[0]}` : ""}
                          </span>
                        </span>
                        <span class="bt">Open</span>
                      </a>
                    </li>
                  ))}
                </ul>
              )}
              <form class="net-form" onSubmit={createBucket} data-plus="Bucket">
                <label class="field">
                  <span>New bucket name</span>
                  <input
                    id="s3-new-bucket"
                    class="mono"
                    value={bucketName}
                    onInput={(e) => setBucketName(e.currentTarget.value)}
                    placeholder="new-bucket-name"
                    pattern="[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]"
                    spellcheck={false}
                    required
                  />
                </label>
                <label class="check">
                  <input type="checkbox" checked={versioning} onChange={(e) => setVersioning(e.currentTarget.checked)} />
                  <span>Keep old versions</span>
                </label>
                <div class="btn-row">
                  <button class="btn secondary" type="submit" disabled={act.busy || !bucketName.trim()}>
                    Create bucket
                  </button>
                </div>
              </form>
            </section>
          )}

          <section aria-labelledby="s3-keys">
            <h2 id="s3-keys">Access keys</h2>
            {data.keys_error ? (
              <p class="muted">{data.keys_error}</p>
            ) : data.keys.length === 0 ? (
              <Empty title="No app keys yet">An app key gives one application its own limited access: create one below.</Empty>
            ) : (
              <ul class="list" aria-label="Access keys">
                {data.keys.map((k) => (
                  <KeyRowView key={k.access_key} k={k} cid={cid} onRevoked={reload} />
                ))}
              </ul>
            )}
            {!data.keys_error && data.buckets.length > 0 && (
              <form class="net-form" onSubmit={createKey}>
                <label class="field">
                  <span>Name</span>
                  <input
                    id="s3-key-name"
                    value={keyName}
                    onInput={(e) => setKeyName(e.currentTarget.value)}
                    placeholder="terraform"
                    maxLength={32}
                    required
                  />
                </label>
                <fieldset class="field">
                  <legend>Buckets it can use</legend>
                  {data.buckets.map((b) => (
                    <label class="check" key={b.name}>
                      <input
                        type="checkbox"
                        checked={keyBuckets.includes(b.name)}
                        onChange={(e) => toggleBucket(b.name, e.currentTarget.checked)}
                      />
                      <span class="mono">{b.name}</span>
                    </label>
                  ))}
                </fieldset>
                <fieldset class="field">
                  <legend>Access</legend>
                  <label class="check">
                    <input type="radio" name="s3-key-access" checked={!readOnly} onChange={() => setReadOnly(false)} />
                    <span>Read and write</span>
                  </label>
                  <label class="check">
                    <input type="radio" name="s3-key-access" checked={readOnly} onChange={() => setReadOnly(true)} />
                    <span>Read only</span>
                  </label>
                </fieldset>
                <div class="btn-row">
                  <button class="btn secondary" type="submit" disabled={act.busy || !keyName.trim() || keyBuckets.length === 0}>
                    Create key
                  </button>
                </div>
              </form>
            )}
          </section>

          <section aria-labelledby="s3-forget">
            <h2 id="s3-forget">Connection</h2>
            <Ask
              label="Forget this connection"
              title={`Forget ${data.conn.name}?`}
              confirmLabel="Forget"
              busy={act.busy}
              secondary
              onConfirm={forget}
            >
              OpsDesk deletes its saved keys for {data.conn.name}. Nothing on the endpoint changes.
            </Ask>
          </section>
        </>
      )}
    </div>
  );
}

