// Files: the two first pages (Machines, Cloud storage), and inside a place one file-manager layout with
// the folder tree on the left.
import { useRef } from "preact/hooks";
import { LocalView } from "./local";
import { S3View } from "./s3";
import { SftpView } from "./sftp";
import { FilesTree, TreeEdge } from "./tree";
import { useDevices } from "../../store";
import { decode } from "../../router";
import { FileBrowser } from "./browser";
import { PlacesView } from "./places";
import { partOf } from "./part";
import "./explorer.css";
import "./fm.css";

function AppFilesView({ rest }: { rest: string }) {
  const cid = rest.slice("/app/".length).split("/")[0];
  const name = decode(cid);
  const { devices } = useDevices();
  const device = devices.find((d) => d.vpn?.name === name);
  return (
    <FileBrowser
      spot={{ kind: "app", cid: name, bucket: "" }}
      title={device?.name || name}
      home={{ href: "/app/files", label: "Machines" }}
    />
  );
}

export function FilesView({ path }: { path: string }) {
  const shell = useRef<HTMLDivElement>(null);
  const rest = path.startsWith("/files") ? path.slice("/files".length) : "";
  // The bare SFTP and S3 addresses are the two parts themselves, so old links keep working.
  if (/^(\/(sftp|s3))?\/?$/.test(rest)) return <PlacesView part={partOf(path)} />;
  const sftp = rest.startsWith("/sftp/");
  const local = rest === "/local" || rest.startsWith("/local/");
  const app = rest === "/app" || rest.startsWith("/app/");
  return (
    <div class="fshell" ref={shell}>
      <FilesTree />
      <TreeEdge shell={shell} />
      <div class="fmain" key={rest /* another place starts anew: its list, selection and search */}>
        {local ? <LocalView /> : sftp ? <SftpView path={`/files${rest}`} /> : app ? <AppFilesView rest={rest} /> : <S3View path={`/files${rest}`} />}
      </div>
    </div>
  );
}
