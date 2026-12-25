// S3 route switcher for store and bucket pages. The bare /files/s3 is the Cloud storage page (index.tsx).
import { decode } from "../../router";
import { S3Bucket } from "./s3-bucket";
import { S3Conn } from "./s3-connections";

export function S3View({ path }: { path: string }) {
  const rest = path
    .slice("/files/s3".length)
    .split("/")
    .filter(Boolean)
    .map(decode);
  if (rest.length >= 3 && rest[1] === "b") return <S3Bucket cid={rest[0]} bucket={rest[2]} />;
  return <S3Conn cid={rest[0] ?? ""} />;
}
