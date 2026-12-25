// What the toolbar does. Deleting and uploading are the website's own; the rest are the same operations.
import { ask } from "../../src/modal";
import type { Item } from "../../src/views/files/browser-core";
import { changed, fileUrl, remove, saveZip, type Spot } from "../../src/views/files/ops";
import { errMessage, op } from "../../src/views/network/common";

export function download(spot: Spot, items: Item[]) {
  if (!items.length) return;
  if (items.length === 1 && !items[0].dir) {
    const a = document.createElement("a");
    a.href = fileUrl(spot, items[0].id, "download");
    a.download = items[0].name;
    a.click();
  } else void saveZip({ ...spot, items: items.map((i) => i.id) });
}

export const erase = (spot: Spot, items: Item[]) => remove({ ...spot, items: items.map((i) => i.id) }, false);

function askName(title: string, first: string, button: string): Promise<string | undefined> {
  return ask<string>(title, (close) => (
    <form
      class="pp-form"
      onSubmit={(e) => {
        e.preventDefault();
        const name = String(new FormData(e.currentTarget).get("name") ?? "").trim();
        if (name) close(name);
      }}
    >
      <input name="name" aria-label="Name" defaultValue={first} autoFocus spellcheck={false} autoComplete="off" required />
      <div class="btn-row">
        <button type="submit" class="btn">{button}</button>
        <button type="button" class="btn secondary" onClick={() => close()}>Cancel</button>
      </div>
    </form>
  ));
}

/** Runs one change; resolves to the server's message when it was refused. `made` gets the new item. */
async function change(operation: string, input: Record<string, unknown>, made: (item: string) => void): Promise<string | void> {
  try {
    const r = await op<{ item: string }>(operation, input);
    made(r.item);
  } catch (e) {
    return errMessage(e);
  }
  changed();
}

export async function newFolder(spot: Spot, path: string, made: (item: string) => void) {
  const name = await askName("New folder", "", "Create");
  if (name) return change("files.mkdir", { ...spot, path, name }, made);
}

export async function rename(spot: Spot, item: Item, made: (item: string) => void) {
  const name = await askName(`Rename ${item.name}`, item.name, "Rename");
  if (name && name !== item.name) return change("files.rename", { ...spot, item: item.id, name }, made);
}
