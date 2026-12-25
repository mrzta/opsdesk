// One SFTP server: the files are the shared explorer.
import { storesChanged } from "./connect";
import { read } from "../../api";
import { ask } from "../../modal";
import { navigate, decode } from "../../router";
import { op } from "../network/common";
import { useLoader } from "../settings/common";
import { FileBrowser } from "./browser";
import { Skeleton } from "../../ui";

type SftpConn = {
  id: string;
  name: string;
  host: string;
  port: number;
  username: string;
  root_path: string;
  auth: string;
  fingerprint: string;
  key_type: string;
  demo: boolean;
  has_password: boolean;
  has_key: boolean;
  managed: boolean;
};

/** /files/sftp/<id>; the bare /files/sftp is the Machines page (index.tsx). */
export function SftpView({ path }: { path: string }) {
  const cid = path.slice("/files/sftp".length).split("/").filter(Boolean)[0] ?? "";
  return <SftpBrowser cid={decode(cid)} />;
}

function SftpBrowser({ cid }: { cid: string }) {
  const { data, error } = useLoader<{ conn: SftpConn }>(() => read("sftp.connection", { cid }), [cid]);
  if (error) return <p class="error" role="alert">{error}</p>;
  if (!data) return <Skeleton />;
  const conn = data.conn;
  async function forget() {
    const yes = await ask<boolean>(`Forget ${conn.name}?`, (close) => (
      <>
        <p>OpsDesk deletes its saved password or key for {conn.username}@{conn.host}. Nothing on the server changes.</p>
        <div class="btn-row">
          <button type="button" class="btn danger" onClick={() => close(true)}>Forget</button>
          <button type="button" class="btn secondary" onClick={() => close()}>Cancel</button>
        </div>
      </>
    ));
    if (!yes) return;
    await op("sftp.forget", { cid });
    storesChanged();
    navigate("/app/files");
  }
  return (
    <FileBrowser
      spot={{ kind: "sftp", cid, bucket: "" }}
      title={conn.name}
      root={`${conn.root_path.replace(/\/+$/, "")}/`}
      home={{ href: "/app/files", label: "Machines" }}
      tabs={<span class="fm-conn"><span class="mono">{conn.username}@{conn.host}:{conn.port}</span>{!conn.managed && <> <button type="button" class="xbtn" onClick={() => void forget()}>Forget</button></>}</span>}
    />
  );
}
