// Files has two parts, Machines (/app/files) and Cloud storage (/app/files/s3). The menu's "Files" item
// goes to the part used last; every other address says which part it means.
import { save, saved } from "../../storage";

const KEY = "opsdesk.files.part";

export type Part = "machines" | "cloud";

export const partOf = (path: string): Part => (/^\/files\/s3(\/|$)/.test(path) ? "cloud" : "machines");

/** Where the menu's "Files" item leads, given the page open now (a Files page is remembered). */
export function filesHome(path: string): string {
  if (/^\/files(\/|$)/.test(path)) save(KEY, partOf(path));
  return saved(KEY) === "cloud" ? "/files/s3" : "/files";
}
