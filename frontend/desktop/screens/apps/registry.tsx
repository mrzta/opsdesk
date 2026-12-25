// The Registries page: connections list and the form that connects Docker Hub or a registry.
import { PickButton } from "../../../src/views/vault/pick-button";
import { useEffect, useState } from "preact/hooks";
import { call, read } from "../../../src/api";
import { PageHead } from "../../../src/page-head";
import { dockerTabs } from "../../../src/views/docker/tabs";
import type { DockerStatus } from "../../../src/views/docker/status";
import { StatusLine, errText } from "./common";
import { RegistryConn } from "./registry-conn";
import { RegistryRepo } from "./registry-repo";
import type { RegPlace, SafeConn } from "./registry-types";

export function RegistryPage({ initial, status }: {
  initial?: { cid?: string; repo?: string };
  status: DockerStatus | undefined;
}) {
  const [place, setPlace] = useState<RegPlace>(() =>
    initial?.cid
      ? initial.repo
        ? { kind: "repo", cid: initial.cid, repo: initial.repo }
        : { kind: "conn", cid: initial.cid }
      : { kind: "index" },
  );
  const [version, setVersion] = useState(0);
  const back = () => setPlace({ kind: "index" });
  return (
    <>
      {place.kind === "index" && (
        <RegistryIndex
          key={version}
          status={status}
          onOpen={(cid) => setPlace({ kind: "conn", cid })}
          onConnected={(cid) => setPlace({ kind: "conn", cid })}
        />
      )}
      {place.kind === "conn" && (
        <RegistryConn
          key={`${place.cid}:${version}`}
          cid={place.cid}
          onOpenRepo={(cid, repo) => setPlace({ kind: "repo", cid, repo })}
          onForgot={() => {
            setVersion((n) => n + 1);
            back();
          }}
        />
      )}
      {place.kind === "repo" && (
        <RegistryRepo
          key={`${place.cid}:${place.repo}:${version}`}
          cid={place.cid}
          repo={place.repo}
          onDeleted={() => {
            setVersion((n) => n + 1);
            setPlace({ kind: "conn", cid: place.cid });
          }}
        />
      )}
    </>
  );
}

function RegistryIndex({ status, onOpen, onConnected }: {
  status: DockerStatus | undefined;
  onOpen: (cid: string) => void;
  onConnected: (cid: string) => void;
}) {
  const [data, setData] = useState<{ connections: SafeConn[] } | null>(null);
  const [error, setError] = useState("");
  const [adding, setAdding] = useState(false);
  const [turn, setTurn] = useState(0);
  useEffect(() => {
    let stop = false;
    read<{ connections: SafeConn[] }>("registry.connections").then(
      (r) => !stop && (setData(r), setError("")),
      (e) => !stop && setError(errText(e)),
    );
    return () => void (stop = true);
  }, [turn]);
  const reload = () => setTurn((n) => n + 1);
  const empty = !!data && data.connections.length === 0;
  return (
    <div class="ap-screen">
      <PageHead
        title="Docker"
        status={status?.text}
        tone={status?.tone}
        tabs={dockerTabs("registries")}
        actions={data && !empty && !adding ? (
          <button type="button" class="ap-btn" data-plus="Registry" onClick={() => setAdding(true)}>Connect a registry</button>
        ) : undefined}
      />
      <div class="ap-content">
        {error && (
          <p class="ap-err" role="alert">
            {error}{!data && <> <button type="button" class="ap-linkbtn" onClick={reload}>Try again</button></>}
          </p>
        )}
        {!data && !error && <p class="ap-muted" role="status">Loading registries…</p>}
        {data && (
          <>
            {data.connections.length > 0 && (
              <ul class="ap-rows" aria-label="Registry connections">
                {data.connections.map((c) => (
                  <li key={c.id} class="ap-rowline">
                    <button type="button" class="ap-rowlink" onClick={() => onOpen(c.id)}>
                      <strong>{c.name}</strong>
                      <small>{c.kind_label}{c.username ? ` · ${c.username}` : ""}{c.endpoint ? ` · ${c.endpoint}` : ""}</small>
                    </button>
                    <button type="button" class="ap-btn ap-mini" onClick={() => onOpen(c.id)}>Open</button>
                  </li>
                ))}
              </ul>
            )}
            {(empty || adding) ? (
              <section class="ap-section" aria-label="Connect Docker Hub or a registry">
                <h2 class="ph-section">Connect Docker Hub or a registry</h2>
                <ConnectForm
                  done={(cid) => {
                    setAdding(false);
                    reload();
                    onConnected(cid);
                  }}
                />
                {!empty && <div><button type="button" class="ap-btn" onClick={() => setAdding(false)}>Cancel</button></div>}
              </section>
            ) : null}
          </>
        )}
      </div>
    </div>
  );
}

function ConnectForm({ done }: { done: (cid: string) => void }) {
  const [url, setUrl] = useState("");
  const [username, setUsername] = useState("");
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  async function connect(e: Event) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setNote("");
    try {
      const r = await call<{ cid: string; name: string }>("registry.connect", { url, username, token });
      setToken("");
      setNote(`Connected ${r.name}.`);
      done(r.cid);
    } catch (x) {
      setError(errText(x));
      setBusy(false);
    }
  }
  return (
    <div class="ap-window">
      <p class="ap-muted">
        For Docker Hub leave the address empty and use your Docker Hub username and an access token (Account settings
        → Personal access tokens, with Read/Write/Delete). For a private registry paste its address (for example
        https://registry.example.com) and credentials. Credentials are stored root-only, never shown again, and
        tested before saving.
      </p>
      <form class="ap-form ph-form" onSubmit={connect} autoComplete="off">
        <label class="dk-field">
          <span>Address (empty for Docker Hub)</span>
          <input value={url} onInput={(e) => setUrl(e.currentTarget.value)} placeholder="https://cr.example.com" spellcheck={false} />
        </label>
        <label class="dk-field">
          <span>Username</span>
          <input value={username} onInput={(e) => setUsername(e.currentTarget.value)} spellcheck={false} />
        </label>
        <label class="dk-field">
          <span>Token</span>
          <input type="password" value={token} onInput={(e) => setToken(e.currentTarget.value)} autoComplete="off" />
        </label>
        <PickButton set={setToken} />
        <div class="ap-actions">
          <button type="submit" class="dk-btn primary" disabled={busy || !token || (!url.trim() && !username.trim())}>
            {busy ? "Connecting…" : "Connect"}
          </button>
        </div>
      </form>
      <StatusLine error={error} note={note} />
    </div>
  );
}
