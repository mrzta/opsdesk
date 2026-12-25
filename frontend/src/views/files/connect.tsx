// Connecting cloud (S3) storage or an SFTP server, in a window.
import { PickButton } from "../vault/pick-button";
import { useState } from "preact/hooks";
import { ask } from "../../modal";
import { navigate } from "../../router";
import { op } from "../network/common";
import { Status, usePartAction } from "../settings/common";

const enc = encodeURIComponent;
type S3Result = { cid: string; name: string; endpoint: string; bucket: string; prefix: string };
type SftpResult = {
  cid: string;
  name: string;
  host: string;
  port: number;
  username: string;
  root_path: string;
  fingerprint: string;
  key_type: string;
  saved: boolean;
  needs_confirm: boolean;
};

export const CHANGED = "opsdesk-stores";
/** A server or store was added or forgotten: the list on the left reads them again. */
export const storesChanged = () => void dispatchEvent(new Event(CHANGED));

export const connectS3 = () => void ask<void>("Add cloud storage (S3)", (close) => <S3Form done={() => close()} />);
export const connectSftp = () => void ask<void>("Add an SFTP server", (close) => <SftpForm done={() => close()} />);

function S3Form({ done }: { done: () => void }) {
  const act = usePartAction(async () => {});
  const [link, setLink] = useState("");
  const [accessKey, setAccessKey] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [name, setName] = useState("");
  const [region, setRegion] = useState("us-east-1");
  const [insecure, setInsecure] = useState(false);

  async function connect(e: Event) {
    e.preventDefault();
    const r = await act.run(
      () =>
        op<S3Result>("s3.connect", {
          link,
          access_key: accessKey,
          secret_key: secretKey,
          name,
          region,
          insecure,
        }),
      (res) => `Connected to ${res.name}.`,
    );
    if (r) {
      storesChanged();
      done();
      navigate(`/app/files/s3/${enc(r.cid)}${r.bucket ? `/b/${enc(r.bucket)}${r.prefix ? `?prefix=${enc(r.prefix)}` : ""}` : ""}`);
    }
  }

  return (
    <>
      <p class="muted">
        Admin keys manage buckets and app keys. Keys stay on this server, readable only by root, and are never shown
        again. The connection is tested before it is saved.
      </p>
      <form class="net-form" onSubmit={connect} autoComplete="off">
        <label class="field">
          <span>Address (the endpoint or a bucket)</span>
          <input
            id="s3-link" autofocus
            value={link}
            onInput={(e) => setLink(e.currentTarget.value)}
            placeholder="https://s3.example.com/my-bucket"
            spellcheck={false}
            required
          />
        </label>
        <label class="field">
          <span>Username (access key)</span>
          <input
            id="s3-access"
            class="mono"
            value={accessKey}
            onInput={(e) => setAccessKey(e.currentTarget.value)}
            spellcheck={false}
            required
          />
        </label>
        <label class="field">
          <span>Token (secret key)</span>
          <input
            id="s3-secret"
            class="mono"
            type="password"
            value={secretKey}
            onInput={(e) => setSecretKey(e.currentTarget.value)}
            autoComplete="off"
            spellcheck={false}
            required
          />
        </label>
        <PickButton set={setSecretKey} />
        <details class="more">
          <summary>More options</summary>
          <div class="net-form">
            <label class="field">
              <span>Name (optional)</span>
              <input id="s3-name" value={name} onInput={(e) => setName(e.currentTarget.value)} placeholder="defaults to the host name" />
            </label>
            <label class="field">
              <span>Region</span>
              <input id="s3-region" class="mono" value={region} onInput={(e) => setRegion(e.currentTarget.value)} placeholder="us-east-1" spellcheck={false} />
            </label>
            <label class="check">
              <input type="checkbox" checked={insecure} onChange={(e) => setInsecure(e.currentTarget.checked)} />
              <span>Don't check the TLS certificate (self-signed endpoints only)</span>
            </label>
          </div>
        </details>
        <div class="btn-row">
          <button class="btn" type="submit" disabled={act.busy || !link.trim() || !accessKey.trim() || !secretKey.trim()}>
            {act.busy ? "Connecting…" : "Connect"}
          </button>
        </div>
      </form>
      <Status error={act.error} note={act.note} />
    </>
  );
}

function SftpForm({ done }: { done: () => void }) {
  const act = usePartAction(async () => {});
  const [host, setHost] = useState("");
  const [port, setPort] = useState("22");
  const [username, setUsername] = useState("root");
  const [name, setName] = useState("");
  const [rootPath, setRootPath] = useState("/");
  const [auth, setAuth] = useState<"password" | "key">("password");
  const [password, setPassword] = useState("");
  const [privateKey, setPrivateKey] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [pending, setPending] = useState<SftpResult | null>(null);

  function payload(fingerprint = "") {
    return {
      host: host.trim(),
      port: port.trim(),
      username: username.trim(),
      name: name.trim(),
      root_path: rootPath.trim() || "/",
      auth,
      password,
      private_key: privateKey,
      passphrase,
      fingerprint,
    };
  }

  async function probe(e: Event) {
    e.preventDefault();
    setPending(null);
    const r = await act.run(
      () => op<SftpResult>("sftp.connect", payload()),
      (res) => (res.needs_confirm ? "Check the host key below before connecting." : `Connected to ${res.name}.`),
    );
    if (!r) return;
    if (r.saved) {
      storesChanged();
      done();
      navigate(`/app/files/sftp/${enc(r.cid)}?path=${enc(r.root_path || "/")}`);
      return;
    }
    if (r.needs_confirm) setPending(r);
  }

  async function confirmAndSave() {
    if (!pending) return;
    const r = await act.run(
      () => op<SftpResult>("sftp.connect", payload(pending.fingerprint)),
      (res) => `Saved ${res.name}.`,
    );
    if (r?.saved) {
      storesChanged();
      done();
      setPending(null);
      setPassword("");
      setPrivateKey("");
      setPassphrase("");
      navigate(`/app/files/sftp/${enc(r.cid)}?path=${enc(r.root_path || "/")}`);
    }
  }

  return (
    <>
      <p class="muted">
        Credentials stay on this server, encrypted and never shown again. The host key is checked before saving.
      </p>
      <form class="net-form" onSubmit={probe} autoComplete="off">
        <label class="field">
          <span>Host name or address</span>
          <input id="sftp-host" autofocus class="mono" value={host} onInput={(e) => setHost(e.currentTarget.value)} placeholder="nas.example.net" required />
        </label>
        <div class="form-grid">
          <label class="field">
            <span>Port</span>
            <input id="sftp-port" class="mono" inputMode="numeric" value={port} onInput={(e) => setPort(e.currentTarget.value)} />
          </label>
          <label class="field">
            <span>User name</span>
            <input id="sftp-user" class="mono" value={username} onInput={(e) => setUsername(e.currentTarget.value)} required />
          </label>
        </div>
        <label class="field">
          <span>Sign in with</span>
          <select id="sftp-auth" value={auth} onChange={(e) => setAuth(e.currentTarget.value as "password" | "key")}>
            <option value="password">Password</option>
            <option value="key">Private key</option>
          </select>
        </label>
        {auth === "password" ? (
          <>
            <label class="field">
              <span>Password</span>
              <input id="sftp-pass" type="password" autoComplete="new-password" value={password} onInput={(e) => setPassword(e.currentTarget.value)} required />
            </label>
            <PickButton set={setPassword} />
          </>
        ) : (
          <>
            <label class="field">
              <span>Private key (PEM / OpenSSH)</span>
              <textarea id="sftp-key" class="mono" rows={5} value={privateKey} onInput={(e) => setPrivateKey(e.currentTarget.value)} required />
            </label>
            <PickButton set={setPrivateKey} />
            <label class="field">
              <span>Key passphrase (optional)</span>
              <input id="sftp-key-pass" type="password" autoComplete="new-password" value={passphrase} onInput={(e) => setPassphrase(e.currentTarget.value)} />
            </label>
            <PickButton set={setPassphrase} />
          </>
        )}
        <details class="more">
          <summary>More options</summary>
          <div class="net-form">
            <label class="field">
              <span>Name (optional)</span>
              <input id="sftp-name" value={name} onInput={(e) => setName(e.currentTarget.value)} placeholder="defaults to the host name" />
            </label>
            <label class="field">
              <span>Root folder (optional)</span>
              <input id="sftp-root" class="mono" value={rootPath} onInput={(e) => setRootPath(e.currentTarget.value)} placeholder="/" />
            </label>
          </div>
        </details>
        {!pending && (
          <div class="btn-row">
            <button class="btn" type="submit" disabled={act.busy || !host.trim() || !username.trim()}>
              {act.busy ? "Checking…" : "Check server and continue"}
            </button>
          </div>
        )}
      </form>
      {pending && (
        <section class="card flow" aria-label="Confirm host key">
          <h3>Confirm this server's host key</h3>
          <p class="muted">Compare this fingerprint with the one shown by your server administrator before saving.</p>
          <dl>
            <dt>Host</dt><dd class="mono">{pending.host}:{pending.port}</dd>
            <dt>Key type</dt><dd class="mono">{pending.key_type}</dd>
            <dt>Fingerprint</dt><dd class="mono">{pending.fingerprint}</dd>
          </dl>
          <div class="btn-row">
            <button type="button" class="btn" disabled={act.busy} onClick={() => void confirmAndSave()}>
              {act.busy ? "Saving…" : "Trust this key and save"}
            </button>
            <button type="button" class="btn secondary" onClick={() => setPending(null)}>Cancel</button>
          </div>
        </section>
      )}
      <Status error={act.error} note={act.note} />
    </>
  );
}
