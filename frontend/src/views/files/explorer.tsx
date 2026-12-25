// A file-explorer layout shared by the SFTP and S3 clients: path bar, sortable list with icons,
// filter, drag-and-drop upload, per-row menu and an inspector with preview. It only renders; the
// callers own listing, navigation and every operation.
import {
  Archive,
  File as FileIcon,
  FileImage,
  FileText,
  Folder,
  Link2,
} from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import { failText } from "../../crash";
import { fetchRaw } from "../../api";
import "./explorer.css";

export type XItem = {
  id: string;
  name: string;
  kind: "dir" | "file" | "link" | "other";
  size?: number;
  modified?: number; // ms since epoch
  sub?: string;
  href?: string; // folders: where opening goes
};

export type XAction = { label: string; onClick?: () => void; href?: string; danger?: boolean };

export const imageName = (name: string) => /\.(png|jpe?g|gif|webp|svg)$/i.test(name);
const textName = (name: string) => /\.(txt|md|log|json|ya?ml|toml|ini|conf|cfg|csv|xml|html?|css|js|ts|py|sh|env)$/i.test(name);
const archiveName = (name: string) => /\.(zip|tar|gz|tgz|bz2|xz|7z|rar)$/i.test(name);

export function when(ms?: number): string {
  if (!ms) return "";
  const d = new Date(ms);
  const sameYear = d.getFullYear() === new Date().getFullYear();
  return d.toLocaleString(undefined, sameYear
    ? { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }
    : { year: "numeric", month: "short", day: "numeric" });
}

export function KindIcon({ item, size = 18 }: { item: Pick<XItem, "kind" | "name">; size?: number }) {
  if (item.kind === "dir") return <Folder size={size} class="xi dir" aria-hidden="true" />;
  if (item.kind === "link") return <Link2 size={size} class="xi" aria-hidden="true" />;
  if (imageName(item.name)) return <FileImage size={size} class="xi img" aria-hidden="true" />;
  if (archiveName(item.name)) return <Archive size={size} class="xi archive" aria-hidden="true" />;
  if (textName(item.name)) return <FileText size={size} class="xi" aria-hidden="true" />;
  return <FileIcon size={size} class="xi" aria-hidden="true" />;
}

// Inline preview of an image or text file served by the API.
export function Preview({ url, name }: { url: string; name: string }) {
  const [text, setText] = useState("");
  const [error, setError] = useState("");
  const image = imageName(name);
  useEffect(() => {
    if (image) return;
    let stop = false;
    setText("");
    setError("");
    fetchRaw(url, {}, (r) => r.text())
      .then((t) => !stop && setText(t), (e) => !stop && setError(failText(e)));
    return () => {
      stop = true;
    };
  }, [url, image]);
  if (image) return <img class="preview-img" alt="" src={url} />;
  if (error) return <p class="error" role="alert">{error}</p>;
  return <pre class="preview-text">{text || "Loading…"}</pre>;
}
