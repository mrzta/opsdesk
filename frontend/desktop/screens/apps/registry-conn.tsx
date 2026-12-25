// One registry connection: totals, repositories, tags, create repo and forget.
import { useEffect, useState } from "preact/hooks";
import { call, read } from "../../../src/api";
import { bytes } from "../../../src/format";
import { PageHead } from "../../../src/page-head";
import { dockerTabs } from "../../../src/views/docker/tabs";
import { confirmAsk, errText, StatusLine, useAct } from "./common";
import type { ConnView, TagRow } from "./registry-types";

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
  if (t.pulled) parts.push(`last pulled ${datePart(t.pulled)}`);
  if (t.same_image.length > 0) parts.push(`same image as ${t.same_image.join(", ")}`);
  if (t.digest) parts.push(t.digest.slice(7, 19));
  return parts.join(" · ");
}

export function RegistryConn({
  cid,
  onOpenRepo,
  onForgot,
}: {
  cid: string;
  onOpenRepo: (cid: string, repo: string) => void;
  onForgot: () => void;
}) {
  const [data, setData] = useState<ConnView | null>(null);
  const [error, setError] = useState("");
  const [turn, setTurn] = useState(0);
  const [repoName, setRepoName] = useState("");
  const [repoDesc, setRepoDesc] = useState("");
  const [repoPrivate, setRepoPrivate] = useState(false);
  const act = useAct(() => setTurn((n) => n + 1));

  useEffect(() => {
    let stop = false;
    read<ConnView>("registry.conn", { cid }).then(
      (r) => !stop && (setData(r), setError("")),
      (e) => !stop && setError(errText(e)),
    );
    return () => void (stop = true);
  }, [cid, turn]);

  async function forget() {
    if (!data) return;
    const ok = await confirmAsk(`Forget ${data.conn.name}?`, "OpsDesk deletes its saved credentials. Nothing in the registry changes.", "Forget");
    if (!ok) return;
    const r = await act.run(() => call("registry.forget", { cid }), () => "Connection forgotten.");
    if (r !== undefined) onForgot();
  }

  async function deleteTag(repo: string, t: TagRow) {
    if (!data) return;
    const shared = data.shared_deletes && t.same_image.length > 0;
    const ok = await confirmAsk(
      `Delete ${repo}:${t.name}?`,
      shared ? `This registry deletes images, not tags: ${t.same_image.join(", ")} will go too.` : `Anything pulling ${repo}:${t.name} stops finding it.`,
      "Delete",
    );
    if (!ok) return;
    await act.run(
      () => call("registry.tag_delete", { cid, repo, tag: t.name, force: shared }),
      () => `Deleted ${repo}:${t.name}.`,
    );
  }

  async function createRepo(e: Event) {
    e.preventDefault();
    if (!data) return;
    const r = await act.run(
      () => call<{ cid: string; repo: string; created: boolean }>("registry.repo_create", { cid, name: repoName, description: repoDesc, private: repoPrivate }),
      (res) => (res.created ? `Repository ${res.repo} created.` : `Added ${res.repo} to the list (it fills in once an image is pushed).`),
    );
    if (r) {
      setRepoName("");
      setRepoDesc("");
      setRepoPrivate(false);
      if (r.created) onOpenRepo(cid, r.repo);
    }
  }

  const status = data ? {
    text: [data.conn.kind_label, data.conn.username, data.conn.endpoint].filter(Boolean).join(" · "),
    tone: data.error ? "bad" as const : undefined,
  } : undefined;
  return (
    <div class="ap-screen">
      <PageHead
        title={data?.conn.name ?? "Registry connection"}
        status={status?.text}
        tone={status?.tone}
        back={{ label: "Registries", href: "/app/apps/registries" }}
        tabs={dockerTabs("registries")}
        actions={data ? (
          <button type="button" class="ap-btn danger" disabled={act.busy} onClick={() => void forget()}>Forget this connection</button>
        ) : undefined}
      />
      <div class="ap-content">
        {!data && !error && <p class="ap-muted" role="status">Loading registry…</p>}
        {!data && error && (
          <p class="ap-err" role="alert">
            {error}{" "}
            <button type="button" class="ap-linkbtn" onClick={() => setTurn((n) => n + 1)}>Try again</button>
          </p>
        )}
        {data && (
          <>
            {data.error && <p class="ap-err" role="alert">{data.error}</p>}
            <div class="ap-figs">
              <div><strong>{data.totals.repos}</strong><small>Repositories</small></div>
              <div><strong>{data.totals.tags}</strong><small>Images (tags)</small></div>
              <div><strong>{bytes(data.totals.size)}</strong><small>Storage, shared images counted once</small></div>
            </div>
            <StatusLine error={act.error} note={act.note} />

            {!data.error && data.repos.length === 0 && (
              <p class="ap-muted">No repositories yet. A repository appears here when you push the first image to this registry.</p>
            )}

            {data.repos.map((r) => (
              <section class="ap-section" key={r.name} aria-label={r.name}>
                <div class="ap-sechead">
                  <h2 class="ph-section ap-mono">
                    <button type="button" class="ap-linkbtn" onClick={() => onOpenRepo(cid, r.name)}>{r.name}</button>
                    {r.private && data.conn.kind === "hub" && <span class="ap-tagpill">private</span>}
                  </h2>
                  <button type="button" class="ap-btn ap-mini" onClick={() => onOpenRepo(cid, r.name)}>Manage</button>
                </div>
                <p class="ap-muted">
                  {r.tags.length} tag{r.tags.length === 1 ? "" : "s"} · {bytes(r.size)}
                  {data.conn.kind === "hub" ? ` · ${r.pulls} pulls` : ""}
                  {r.updated ? ` · updated ${datePart(r.updated)}` : ""}
                  {r.description ? ` · ${r.description}` : ""}
                </p>
                {r.tags_error && <p class="ap-err" role="alert">{r.tags_error}</p>}
                {r.tags.length > 0 && (
                  <ul class="ap-taglist" aria-label={`Tags in ${r.name}`}>
                    {r.tags.map((t) => (
                      <li key={t.name} class="ap-rowline">
                        <span class="ap-titlerow">
                          <strong class="ap-mono">{r.name}:{t.name}</strong>
                          <small>{tagSub(t)}</small>
                        </span>
                        <button type="button" class="ap-btn ap-mini danger" disabled={act.busy} onClick={() => void deleteTag(r.name, t)}>Delete</button>
                      </li>
                    ))}
                  </ul>
                )}
                {r.tags.length === 0 && !r.tags_error && (
                  <p class="ap-muted">
                    Empty: no images in this repository.{" "}
                    <button type="button" class="ap-linkbtn" onClick={() => onOpenRepo(cid, r.name)}>Push one or delete it</button>.
                  </p>
                )}
              </section>
            ))}

            <section class="ap-section" aria-label="New repository">
              <h2 class="ph-section">{data.can_create ? "New repository" : "Add a repository to watch"}</h2>
              <form class="ap-form ph-form" onSubmit={createRepo}>
                <label class="dk-field">
                  <span>Repository name</span>
                  <input
                    class="ap-mono"
                    value={repoName}
                    onInput={(e) => setRepoName(e.currentTarget.value)}
                    placeholder={data.can_create ? "new-repository" : "owner/repository"}
                    spellcheck={false}
                    required
                  />
                </label>
                {data.can_create && (
                  <>
                    <label class="dk-field">
                      <span>Short description (optional)</span>
                      <input value={repoDesc} onInput={(e) => setRepoDesc(e.currentTarget.value)} maxLength={100} />
                    </label>
                    <label class="ap-check">
                      <input type="checkbox" checked={repoPrivate} onChange={(e) => setRepoPrivate(e.currentTarget.checked)} />
                      <span>Private</span>
                    </label>
                  </>
                )}
                <div class="ap-actions">
                  <button class="dk-btn" type="submit" disabled={act.busy || !repoName.trim()}>{data.can_create ? "Create" : "Add"}</button>
                </div>
              </form>
            </section>
          </>
        )}
      </div>
    </div>
  );
}
