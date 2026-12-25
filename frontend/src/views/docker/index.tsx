// Docker: direct Docker Hub and private container-registry client (connections, repositories,
// tags, image cleanup and repository settings). Independent add-on tool.
import "../services/apps.css";
import { RegistryForm } from "./connect";
import { useState } from "preact/hooks";
import { read } from "../../api";
import { bytes } from "../../format";
import { navigate, decode } from "../../router";
import { ask } from "../../modal";
import { errMessage, op } from "../network/common";
import { Ask, Status, useLoader, usePartAction } from "../settings/common";
import { Skeleton } from "../../ui";
import { useDocker } from "../../docker-data";
import { PageHead } from "../../page-head";
import { dockerStatus } from "./status";
import { dockerTabs } from "./tabs";
import { ContainerView, ContainersView } from "./containers";
import { StackPage, StacksPage } from "./stacks";

type SafeConn = {
  id: string;
  kind: string;
  kind_label: string;
  name: string;
  username: string;
  url: string;
  endpoint: string;
  has_token: boolean;
  pull_prefix: string;
};
type TagRow = {
  name: string;
  size: number;
  pushed: string;
  pulled: string;
  digest: string;
  archs: string[];
  same_image: string[];
};
type RepoRow = {
  name: string;
  private: boolean;
  pulls: number;
  updated: string;
  description: string;
  tags: TagRow[];
  tags_error?: string;
  size: number;
};
type RegistryConnView = {
  conn: SafeConn;
  repos: RepoRow[];
  error: string;
  can_create: boolean;
  can_update: boolean;
  shared_deletes: boolean;
  totals: { repos: number; tags: number; size: number };
  truncated: boolean;
};
type RepoInfo = { name: string; private: boolean; pulls: number; updated: string; description: string };
type RegistryRepoView = {
  conn: SafeConn;
  repo: string;
  info: RepoInfo;
  tags: TagRow[];
  error: string;
  plan: TagRow[] | null;
  keep: string;
  can_update: boolean;
  shared_deletes: boolean;
};

const enc = encodeURIComponent;
const base = "/app/apps/registries";
const repoHref = (cid: string, repo: string) => `${base}/${enc(cid)}/r/${repo.split("/").map(enc).join("/")}`;

function datePart(text: string): string {
  if (!text) return "";
  const d = new Date(text);
  return Number.isNaN(d.getTime()) ? text.slice(0, 10) : d.toLocaleDateString();
}

export function DockerView({ path }: { path: string }) {
  // /apps, /apps/stacks[/<server>/<name>], /apps/containers[/<server>/<name>], /apps/registries[/<id>[/r/<repo>]]
  const rest = path.slice("/apps".length).split("/").filter(Boolean).map(decode);
  if (!rest.length) return <StacksPage />;
  if (rest[0] === "containers" && rest.length < 3) return <ContainersView />;
  if (rest[0] === "containers") return <ContainerView host={rest[1]} name={rest[2]} key={rest.slice(1).join("/")} />;
  if (rest[0] === "stacks" && rest.length >= 3) return <StackPage host={rest[1]} name={rest[2]} key={rest.slice(1).join("/")} />;
  if (rest[0] === "stacks") return <StacksPage />;
  if (rest.length === 2) return <RegistryConn cid={rest[1]} />;
  if (rest.length >= 4 && rest[2] === "r") {
    return <RegistryRepo cid={rest[1]} repo={rest.slice(3).join("/")} />;
  }
  return <RegistryIndex />;
}

function RegistryIndex() {
  const { data, error } = useLoader<{ connections: SafeConn[] }>(
    () => read("registry.connections"),
    [],
  );
  const d = useDocker();
  const status = dockerStatus(d);
  const connect = () => void ask<void>("Connect Docker Hub or a registry", (close) => <RegistryForm done={() => close()} />);
  return (
    <div class="docker-page">
      <PageHead
        title="Docker"
        status={status?.text}
        tone={status?.tone}
        tabs={dockerTabs("registries")}
        actions={data ? <button type="button" class="bt" data-plus="Registry" onClick={connect}>Connect a registry</button> : undefined}
      />
      <div class="docker-body">
        {error && <p class="error" role="alert">{error}</p>}
        {!data && !error && <Skeleton />}
        {data && data.connections.length === 0 && (
          <p class="muted">No registries yet. Connect Docker Hub with your username and access token, or add a private registry address and credentials.</p>
        )}
        {data && data.connections.length > 0 && (
          <ul class="registry-list" aria-label="Registry connections">
            {data.connections.map((c) => (
              <li key={c.id}>
                <a class="registry-row" href={`${base}/${enc(c.id)}`}>
                  <span class="who">
                    <strong>{c.name}</strong>
                    <span class="sub">
                      {c.kind_label}
                      {c.username ? ` · ${c.username}` : ""}
                      {c.endpoint ? ` · ${c.endpoint}` : ""}
                    </span>
                  </span>
                  <span class="bt">Open</span>
                </a>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

function RegistryConn({ cid }: { cid: string }) {
  const { data, error, reload } = useLoader<RegistryConnView>(
    () => read("registry.conn", { cid }),
    [cid],
  );
  const act = usePartAction(reload);
  const [repoName, setRepoName] = useState("");
  const [repoDesc, setRepoDesc] = useState("");
  const [repoPrivate, setRepoPrivate] = useState(false);

  async function createRepo(e: Event) {
    e.preventDefault();
    const r = await act.run(
      () =>
        op<{ cid: string; repo: string; created: boolean }>("registry.repo_create", {
          cid,
          name: repoName,
          description: repoDesc,
          private: repoPrivate,
        }),
      (res) =>
        res.created
          ? `Repository ${res.repo} created.`
          : `Added ${res.repo} to the list (it fills in once an image is pushed).`,
    );
    if (r) {
      setRepoName("");
      setRepoDesc("");
      setRepoPrivate(false);
      if (r.created) navigate(repoHref(cid, r.repo));
    }
  }

  async function forget() {
    const r = await act.run(() => op("registry.forget", { cid }), () => "Connection forgotten.");
    if (r) navigate(base);
  }

  async function deleteTag(repo: string, t: TagRow, shared: boolean) {
    const r = await act.run(
      () =>
        op("registry.tag_delete", {
          cid,
          repo,
          tag: t.name,
          force: shared && t.same_image.length > 0,
        }),
      () => `Deleted ${repo}:${t.name}.`,
    );
    return r;
  }

  const status = data ? {
    text: [data.conn.kind_label, data.conn.username, data.conn.endpoint].filter(Boolean).join(" · "),
    tone: data.error ? "bad" as const : undefined,
  } : undefined;
  return (
    <div class="docker-page registry-detail">
      <PageHead
        title={data?.conn.name ?? "Registry connection"}
        status={status?.text}
        tone={status?.tone}
        back={{ label: "Registries", href: base }}
        tabs={dockerTabs("registries")}
        actions={data ? (
          <Ask
            label="Forget this connection"
            title={`Forget ${data.conn.name}?`}
            confirmLabel="Forget"
            busy={act.busy}
            secondary
            onConfirm={forget}
          >
            OpsDesk deletes its saved credentials. Nothing in the registry changes.
          </Ask>
        ) : undefined}
      />
      <div class="docker-body">
        {error && <p class="error" role="alert">{error}</p>}
        {!data && !error && <Skeleton />}
        {data && (
          <>
            {data.error && <p class="error" role="alert">{data.error}</p>}
            <div class="tiles three">
              <div class="tile">
                <span class="tile-label">Repositories</span>
                <strong>{data.totals.repos}</strong>
                <span class="sub">{data.conn.username || data.conn.name}</span>
              </div>
              <div class="tile">
                <span class="tile-label">Images (tags)</span>
                <strong>{data.totals.tags}</strong>
                <span class="sub">across all repositories</span>
              </div>
              <div class="tile">
                <span class="tile-label">Storage</span>
                <strong>{bytes(data.totals.size)}</strong>
                <span class="sub">shared images counted once</span>
              </div>
            </div>

            <Status error={act.error} note={act.note} />

            {data.truncated && (
              <p class="muted">Showing the first 30 of {data.totals.repos} repositories. Images and storage count only those.</p>
            )}

            {!data.error && data.repos.length === 0 && (
              <p class="muted">
                No repositories yet. A repository appears here when you push the first image to this registry.
              </p>
            )}

            {data.repos.map((r) => (
              <section key={r.name} aria-labelledby={`reg-repo-${r.name}`}>
                <div class="section-head">
                  <h2 class="ph-section" id={`reg-repo-${r.name}`}>
                    <a class="mono" href={repoHref(cid, r.name)}>
                      {r.name}
                    </a>{" "}
                    {r.private && data.conn.kind === "hub" && <span class="pill tone-idle">private</span>}
                  </h2>
                  <a class="btn-link" href={repoHref(cid, r.name)}>
                    Manage
                  </a>
                </div>
                <p class="sub">
                  {r.tags.length} tag{r.tags.length === 1 ? "" : "s"} · {bytes(r.size)}
                  {data.conn.kind === "hub" ? ` · ${r.pulls} pulls` : ""}
                  {r.updated ? ` · updated ${datePart(r.updated)}` : ""}
                  {r.description ? ` · ${r.description}` : ""}
                </p>
                {r.tags_error && <p class="error" role="alert">{r.tags_error}</p>}
                {r.tags.length > 0 && (
                  <ul class="list" aria-label={`Tags in ${r.name}`}>
                    {r.tags.map((t) => (
                      <li class="row" key={t.name}>
                        <span class="who">
                          <strong class="mono">
                            {r.name}:{t.name}
                          </strong>
                          <span class="sub">
                            {t.size > 0 && <span>{bytes(t.size)} · </span>}
                            {t.pushed && <span>pushed {datePart(t.pushed)} · </span>}
                            {t.archs?.length > 0 && <span>{t.archs.join(", ")} · </span>}
                            {t.pulled && <span>last pulled {datePart(t.pulled)} · </span>}
                            {t.same_image.length > 0 && <span>same image as {t.same_image.join(", ")} · </span>}
                            {t.digest && <span class="mono">{t.digest.slice(7, 19)}</span>}
                          </span>
                        </span>
                        <Ask
                          label="Delete"
                          title={`Delete ${r.name}:${t.name}?`}
                          confirmLabel="Delete"
                          busy={act.busy}
                          secondary
                          onConfirm={async () => {
                            await deleteTag(r.name, t, data.shared_deletes);
                          }}
                        >
                          {data.shared_deletes && t.same_image.length > 0
                            ? `This registry deletes images, not tags: ${t.same_image.join(", ")} will go too.`
                            : `Anything pulling ${r.name}:${t.name} stops finding it.`}
                        </Ask>
                      </li>
                    ))}
                  </ul>
                )}
                {r.tags.length === 0 && !r.tags_error && (
                  <p class="muted">
                    Empty: no images in this repository.{" "}
                    <a href={repoHref(cid, r.name)}>Push one or delete it</a>.
                  </p>
                )}
              </section>
            ))}

            <section aria-labelledby="reg-new-repo" data-plus="Repository">
              <h2 class="ph-section" id="reg-new-repo">{data.can_create ? "New repository" : "Add a repository to watch"}</h2>
              <form class="net-form ph-form" onSubmit={createRepo}>
                <label class="field">
                  <span>Repository name</span>
                  <input
                    id="reg-repo-name"
                    class="mono"
                    value={repoName}
                    onInput={(e) => setRepoName(e.currentTarget.value)}
                    placeholder={data.can_create ? "new-repository" : "owner/repository"}
                    spellcheck={false}
                    required
                  />
                </label>
                {data.can_create && (
                  <>
                    <label class="field">
                      <span>Short description (optional)</span>
                      <input
                        id="reg-repo-desc"
                        value={repoDesc}
                        onInput={(e) => setRepoDesc(e.currentTarget.value)}
                        maxLength={100}
                      />
                    </label>
                    <label class="check">
                      <input type="checkbox" checked={repoPrivate} onChange={(e) => setRepoPrivate(e.currentTarget.checked)} />
                      <span>Private</span>
                    </label>
                  </>
                )}
                <div class="btn-row">
                  <button class="btn secondary" type="submit" disabled={act.busy || !repoName.trim()}>
                    {data.can_create ? "Create" : "Add"}
                  </button>
                </div>
              </form>
            </section>
          </>
        )}
      </div>
    </div>
  );
}

function RepoSettings({
  cid,
  repo,
  info,
  reload,
}: {
  cid: string;
  repo: string;
  info: RepoInfo;
  reload: () => Promise<void>;
}) {
  const act = usePartAction(reload);
  const [description, setDescription] = useState(info.description || "");
  const [privateRepo, setPrivateRepo] = useState(!!info.private);
  return (
    <section aria-labelledby="reg-repo-settings">
      <h2 class="ph-section" id="reg-repo-settings">Settings</h2>
      <form
        class="net-form ph-form"
        onSubmit={(e) => {
          e.preventDefault();
          void act.run(
            () => op("registry.repo_update", { cid, repo, description, private: privateRepo }),
            () => "Saved.",
          );
        }}
      >
        <label class="field">
          <span>Short description</span>
          <input
            id="reg-repo-description"
            value={description}
            onInput={(e) => setDescription(e.currentTarget.value)}
            maxLength={100}
          />
        </label>
        <label class="check">
          <input type="checkbox" checked={privateRepo} onChange={(e) => setPrivateRepo(e.currentTarget.checked)} />
          <span>Private</span>
        </label>
        <div class="btn-row">
          <button class="btn secondary" type="submit" disabled={act.busy}>
            Save
          </button>
        </div>
      </form>
      <Status error={act.error} note={act.note} />
    </section>
  );
}

function RegistryRepo({ cid, repo }: { cid: string; repo: string }) {
  const { data, error, reload } = useLoader<RegistryRepoView>(
    () => read("registry.repo", { cid, repo }),
    [cid, repo],
  );
  const act = usePartAction(reload);
  const [keepInput, setKeepInput] = useState("3");
  const [preview, setPreview] = useState<{ keep: string; doomed: TagRow[] } | null>(null);
  const [previewBusy, setPreviewBusy] = useState(false);
  const [previewError, setPreviewError] = useState("");
  const [repoConfirm, setRepoConfirm] = useState("");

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
      const r = await read<RegistryRepoView>("registry.repo", { cid, repo, keep });
      setPreview({ keep: r.keep, doomed: r.plan ?? [] });
    } catch (x) {
      setPreviewError(errMessage(x));
      setPreview(null);
    } finally {
      setPreviewBusy(false);
    }
  }

  async function deleteTag(t: TagRow) {
    const r = await act.run(
      () =>
        op("registry.tag_delete", {
          cid,
          repo,
          tag: t.name,
          force: data?.shared_deletes && t.same_image.length > 0,
        }),
      () => `Deleted ${repo}:${t.name}.`,
    );
    if (r) setPreview(null);
  }

  async function deleteRepo() {
    const r = await act.run(
      () => op("registry.repo_delete", { cid, repo, confirm: repoConfirm }),
      () => `Repository ${repo} deleted.`,
    );
    if (r) navigate(`${base}/${enc(cid)}`);
  }

  const ref = data ? `${data.conn.pull_prefix}${repo}` : repo;
  const tags = data?.tags ?? [];

  const status = data ? {
    text: data.error || `${tags.length} ${tags.length === 1 ? "tag" : "tags"}`,
    tone: data.error ? "bad" as const : undefined,
  } : undefined;
  return (
    <div class="docker-page registry-detail">
      <PageHead
        title={<span class="mono">{repo}</span>}
        status={status?.text}
        tone={status?.tone}
        back={{ label: data?.conn.name ?? "Registry", href: data ? `${base}/${enc(cid)}` : base }}
        tabs={dockerTabs("registries")}
      />
      <div class="docker-body">
        {error && <p class="error" role="alert">{error}</p>}
        {!data && !error && <Skeleton />}
        {data && (
          <>
            {data.error && <p class="error" role="alert">{data.error}</p>}
            <p class="sub mono">docker pull {ref}:latest</p>
            <Status error={act.error} note={act.note} />

            <section aria-labelledby="reg-tags">
              <h2 class="ph-section" id="reg-tags">
                Tags <span class="count">{tags.length}</span>
              </h2>
              {tags.length === 0 && !data.error ? (
                <div>
                  <strong>This repository is empty</strong>
                  <p class="muted">
                    It exists{data.conn.kind === "hub" ? " on Docker Hub" : ""} but has no images. To put an image in it:
                  </p>
                  <pre class="cmd">
                    {`docker tag my-image:latest ${ref}:latest\ndocker push ${ref}:latest`}
                  </pre>
                  <p class="muted">Don't need it any more? Delete the empty repository below.</p>
                </div>
              ) : (
                <ul class="list" aria-label="Tags">
                  {tags.map((t) => (
                    <li class="row" key={t.name}>
                      <span class="who">
                        <strong class="mono">{t.name}</strong>
                        <span class="sub">
                          {t.size > 0 && <span>{bytes(t.size)} · </span>}
                          {t.pushed && <span>pushed {datePart(t.pushed)} · </span>}
                          {t.archs?.length > 0 && <span>{t.archs.join(", ")} · </span>}
                          {t.same_image.length > 0 && <span>same image as {t.same_image.join(", ")} · </span>}
                          {t.digest && <span class="mono">{t.digest.slice(7, 19)}</span>}
                        </span>
                      </span>
                      <Ask
                        label="Delete"
                        title={`Delete ${repo}:${t.name}?`}
                        confirmLabel="Delete"
                        busy={act.busy}
                        secondary
                        onConfirm={async () => {
                          await deleteTag(t);
                        }}
                      >
                        {data.shared_deletes && t.same_image.length > 0
                          ? `This registry deletes images, not tags: ${t.same_image.join(", ")} will go too.`
                          : `Anything pulling ${repo}:${t.name} stops finding it.`}
                      </Ask>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            {tags.length > 1 && (
              <section aria-labelledby="reg-cleanup">
                <h2 class="ph-section" id="reg-cleanup">Clean up old tags</h2>
                <form class="net-form ph-form" onSubmit={runPreview}>
                  <label class="field">
                    <span>Keep the newest tags (plus latest)</span>
                    <input
                      id="reg-keep"
                      inputMode="numeric"
                      value={keepInput}
                      onInput={(e) => setKeepInput(e.currentTarget.value)}
                    />
                  </label>
                  <div class="btn-row">
                    <button class="btn secondary" type="submit" disabled={previewBusy}>
                      {previewBusy ? "Checking…" : "Preview"}
                    </button>
                  </div>
                </form>
                {previewError && <p class="error" role="alert">{previewError}</p>}
                {preview && (
                  <div class="stack">
                    {preview.doomed.length === 0 ? (
                      <p class="muted">
                        Nothing to delete: there are no more than {preview.keep} tags besides latest (tags sharing a kept
                        image are kept too).
                      </p>
                    ) : (
                      <>
                        <p>
                          This deletes <strong>{preview.doomed.length}</strong>:{" "}
                          <span class="mono">{preview.doomed.map((t) => t.name).join(", ")}</span>
                        </p>
                        <Ask
                          label="Delete them"
                          title={`Delete ${preview.doomed.length} old tag${preview.doomed.length === 1 ? "" : "s"}?`}
                          confirmLabel="Delete"
                          busy={act.busy}
                          secondary
                          onConfirm={async () => {
                            const r = await act.run(
                              () => op<{ deleted: number; keep: number }>("registry.cleanup", { cid, repo, keep: preview.keep }),
                              (res) =>
                                `Deleted ${res.deleted} old tag${res.deleted === 1 ? "" : "s"}; kept the newest ${res.keep} and latest.`,
                            );
                            if (r) setPreview(null);
                          }}
                        >
                          {preview.doomed.map((t) => t.name).join(", ")} are deleted from {repo}.
                        </Ask>
                      </>
                    )}
                  </div>
                )}
              </section>
            )}

            {data.can_update && <RepoSettings cid={cid} repo={repo} info={data.info} reload={reload} />}

            <section aria-labelledby="reg-delete-repo">
              <h2 class="ph-section" id="reg-delete-repo">Delete repository</h2>
              <Ask
                label={`Delete ${repo}`}
                title={`Delete repository ${repo}?`}
                confirmLabel="Delete repository"
                busy={act.busy}
                disabled={repoConfirm !== repo}
                secondary
                onConfirm={deleteRepo}
              >
                <p>This deletes the repository and every tag in it. It cannot be undone.</p>
                <label class="field">
                  <span>
                    Type <strong>{repo}</strong> to confirm
                  </span>
                  <input
                    class="mono"
                    value={repoConfirm}
                    onInput={(e) => setRepoConfirm(e.currentTarget.value)}
                    autoComplete="off"
                    placeholder={repo}
                  />
                </label>
              </Ask>
            </section>
          </>
        )}
      </div>
    </div>
  );
}
