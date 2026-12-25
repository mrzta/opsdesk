// One repository: tags, cleanup preview, settings and deleting it.
import { useEffect, useState } from "preact/hooks";
import { call, read } from "../../../src/api";
import { bytes } from "../../../src/format";
import { ask } from "../../../src/modal";
import { PageHead } from "../../../src/page-head";
import { dockerTabs } from "../../../src/views/docker/tabs";
import { confirmAsk, errText, StatusLine, useAct } from "./common";
import type { RepoInfo, RepoView, TagRow } from "./registry-types";

function datePart(text: string): string {
  if (!text) return "";
  const d = new Date(text);
  return Number.isNaN(d.getTime()) ? text.slice(0, 10) : d.toLocaleDateString();
}
function tagSub(t: TagRow): string {
  const parts: string[] = [];
  if (t.size > 0) parts.push(bytes(t.size));
  if (t.pushed) parts.push(`pushed ${datePart(t.pushed)}`);
  if (t.archs?.length > 0) parts.push(t.archs.join(", "));
  if (t.same_image.length > 0) parts.push(`same image as ${t.same_image.join(", ")}`);
  if (t.digest) parts.push(t.digest.slice(7, 19));
  return parts.join(" · ");
}

function DeleteRepoAsk({ repo, close }: { repo: string; close: (yes?: boolean) => void }) {
  const [text, setText] = useState("");
  return (
    <>
      <p class="ap-muted">This deletes the repository and every tag in it. It cannot be undone.</p>
      <label class="dk-field">
        <span>Type <strong>{repo}</strong> to confirm</span>
        <input class="ap-mono" value={text} onInput={(e) => setText(e.currentTarget.value)} autoComplete="off" placeholder={repo} />
      </label>
      <div class="ap-actions">
        <button type="button" class="dk-btn danger" disabled={text !== repo} onClick={() => close(true)}>Delete repository</button>
        <button type="button" class="dk-btn" onClick={() => close()}>Cancel</button>
      </div>
    </>
  );
}

function RepoSettings({ cid, repo, info, reload }: { cid: string; repo: string; info: RepoInfo; reload: () => void }) {
  const act = useAct(reload);
  const [description, setDescription] = useState(info.description || "");
  const [privateRepo, setPrivateRepo] = useState(!!info.private);
  return (
    <section class="ap-section" aria-label="Repository settings">
      <h2 class="ph-section">Settings</h2>
      <form
        class="ap-form ph-form"
        onSubmit={(e) => {
          e.preventDefault();
          void act.run(() => call("registry.repo_update", { cid, repo, description, private: privateRepo }), () => "Saved.");
        }}
      >
        <label class="dk-field">
          <span>Short description</span>
          <input value={description} onInput={(e) => setDescription(e.currentTarget.value)} maxLength={100} />
        </label>
        <label class="ap-check">
          <input type="checkbox" checked={privateRepo} onChange={(e) => setPrivateRepo(e.currentTarget.checked)} />
          <span>Private</span>
        </label>
        <div class="ap-actions">
          <button class="dk-btn" type="submit" disabled={act.busy}>Save</button>
        </div>
      </form>
      <StatusLine error={act.error} note={act.note} />
    </section>
  );
}

export function RegistryRepo({ cid, repo, onDeleted }: { cid: string; repo: string; onDeleted: () => void }) {
  const [data, setData] = useState<RepoView | null>(null);
  const [error, setError] = useState("");
  const [turn, setTurn] = useState(0);
  const [keepInput, setKeepInput] = useState("3");
  const [preview, setPreview] = useState<{ keep: string; doomed: TagRow[] } | null>(null);
  const [previewBusy, setPreviewBusy] = useState(false);
  const [previewError, setPreviewError] = useState("");
  const act = useAct(() => setTurn((n) => n + 1));

  useEffect(() => {
    let stop = false;
    read<RepoView>("registry.repo", { cid, repo }).then(
      (r) => !stop && (setData(r), setError("")),
      (e) => !stop && setError(errText(e)),
    );
    return () => void (stop = true);
  }, [cid, repo, turn]);

  async function runPreview(e: Event) {
    e.preventDefault();
    const keep = keepInput.trim();
    if (!/^\d+$/.test(keep) || Number(keep) > 1000) {
      setPreviewError("Keep must be a whole number up to 1000.");
      setPreview(null);
      return;
    }
    setPreviewBusy(true);
    setPreviewError("");
    try {
      const r = await read<RepoView>("registry.repo", { cid, repo, keep });
      setPreview({ keep: r.keep, doomed: r.plan ?? [] });
    } catch (x) {
      setPreviewError(errText(x));
      setPreview(null);
    } finally {
      setPreviewBusy(false);
    }
  }

  async function deleteTag(t: TagRow) {
    if (!data) return;
    const shared = data.shared_deletes && t.same_image.length > 0;
    const ok = await confirmAsk(
      `Delete ${repo}:${t.name}?`,
      shared ? `This registry deletes images, not tags: ${t.same_image.join(", ")} will go too.` : `Anything pulling ${repo}:${t.name} stops finding it.`,
      "Delete",
    );
    if (!ok) return;
    const r = await act.run(
      () => call("registry.tag_delete", { cid, repo, tag: t.name, force: shared }),
      () => `Deleted ${repo}:${t.name}.`,
    );
    if (r !== undefined) setPreview(null);
  }

  async function cleanup() {
    if (!preview || !preview.doomed.length) return;
    const ok = await confirmAsk(
      `Delete ${preview.doomed.length} old tag${preview.doomed.length === 1 ? "" : "s"}?`,
      `${preview.doomed.map((t) => t.name).join(", ")} are deleted from ${repo}.`,
      "Delete",
    );
    if (!ok) return;
    const r = await act.run(
      () => call<{ deleted: number; keep: number }>("registry.cleanup", { cid, repo, keep: preview.keep }),
      (res) => `Deleted ${res.deleted} old tag${res.deleted === 1 ? "" : "s"}; kept the newest ${res.keep} and latest.`,
    );
    if (r) setPreview(null);
  }

  async function deleteRepo() {
    const ok = await ask<boolean>(`Delete repository ${repo}?`, (close) => <DeleteRepoAsk repo={repo} close={close} />);
    if (!ok) return;
    const r = await act.run(
      () => call("registry.repo_delete", { cid, repo, confirm: repo }),
      () => `Repository ${repo} deleted.`,
    );
    if (r !== undefined) onDeleted();
  }

  const ref = data ? `${data.conn.pull_prefix}${repo}` : repo;
  const tags = data?.tags ?? [];
  const status = data ? {
    text: data.error || `${tags.length} ${tags.length === 1 ? "tag" : "tags"}`,
    tone: data.error ? "bad" as const : undefined,
  } : undefined;
  return (
    <div class="ap-screen">
      <PageHead
        title={<span class="ap-mono">{repo}</span>}
        status={status?.text}
        tone={status?.tone}
        back={{ label: data?.conn.name ?? "Registry", href: data ? `/app/apps/registries/${encodeURIComponent(cid)}` : "/app/apps/registries" }}
        tabs={dockerTabs("registries")}
      />
      <div class="ap-content">
        {!data && !error && <p class="ap-muted" role="status">Loading repository…</p>}
        {!data && error && (
          <p class="ap-err" role="alert">
            {error}{" "}
            <button type="button" class="ap-linkbtn" onClick={() => setTurn((n) => n + 1)}>Try again</button>
          </p>
        )}
        {data && (
          <>
            {data.error && <p class="ap-err" role="alert">{data.error}</p>}
            <p class="ap-muted ap-mono">docker pull {ref}:latest</p>
            <StatusLine error={act.error} note={act.note} />

            <section class="ap-section" aria-label="Tags">
              <h2 class="ph-section">Tags <small>{tags.length}</small></h2>
              {tags.length === 0 && !data.error ? (
                <div class="ap-emptybox">
                  <strong>This repository is empty</strong>
                  <p class="ap-muted">It exists{data.conn.kind === "hub" ? " on Docker Hub" : ""} but has no images. To put an image in it:</p>
                  <pre class="ap-code">{`docker tag my-image:latest ${ref}:latest\ndocker push ${ref}:latest`}</pre>
                  <p class="ap-muted">Don't need it any more? Delete the empty repository below.</p>
                </div>
              ) : (
                <ul class="ap-taglist" aria-label="Tags">
                  {tags.map((t) => (
                    <li key={t.name} class="ap-rowline">
                      <span class="ap-titlerow">
                        <strong class="ap-mono">{t.name}</strong>
                        <small>{tagSub(t)}</small>
                      </span>
                      <button type="button" class="ap-btn ap-mini danger" disabled={act.busy} onClick={() => void deleteTag(t)}>Delete</button>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            {tags.length > 1 && (
              <section class="ap-section" aria-label="Clean up old tags">
                <h2 class="ph-section">Clean up old tags</h2>
                <form class="ap-form ph-form" onSubmit={runPreview}>
                  <label class="dk-field">
                    <span>Keep the newest tags (plus latest)</span>
                    <input inputMode="numeric" value={keepInput} onInput={(e) => setKeepInput(e.currentTarget.value)} />
                  </label>
                  <div class="ap-actions">
                    <button class="dk-btn" type="submit" disabled={previewBusy}>{previewBusy ? "Checking…" : "Preview"}</button>
                  </div>
                </form>
                {previewError && <p class="ap-err" role="alert">{previewError}</p>}
                {preview && (
                  <div class="ap-stack">
                    {preview.doomed.length === 0 ? (
                      <p class="ap-muted">Nothing to delete: there are no more than {preview.keep} tags besides latest (tags sharing a kept image are kept too).</p>
                    ) : (
                      <>
                        <p>
                          This deletes <strong>{preview.doomed.length}</strong>:{" "}
                          <span class="ap-mono">{preview.doomed.map((t) => t.name).join(", ")}</span>
                        </p>
                        <div class="ap-actions">
                          <button type="button" class="ap-btn danger" disabled={act.busy} onClick={() => void cleanup()}>Delete them</button>
                        </div>
                      </>
                    )}
                  </div>
                )}
              </section>
            )}

            {data.can_update && <RepoSettings key={`${cid}:${repo}`} cid={cid} repo={repo} info={data.info} reload={() => setTurn((n) => n + 1)} />}

            <section class="ap-section" aria-label="Delete repository">
              <h2 class="ph-section">Delete repository</h2>
              <div class="ap-actions">
                <button type="button" class="ap-btn danger" disabled={act.busy} onClick={() => void deleteRepo()}>Delete {repo}</button>
              </div>
            </section>
          </>
        )}
      </div>
    </div>
  );
}
