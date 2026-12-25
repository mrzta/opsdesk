import { useMemo, useState } from "preact/hooks";
import { FolderPlus, Trash2, X } from "lucide-preact";
import type { VaultGroup, VaultSnapshot } from "./types";
import { failText } from "../../crash";

function collectSubtreeIds(groups: VaultGroup[], rootId: string): Set<string> {
  const out = new Set<string>([rootId]);
  let changed = true;
  while (changed) {
    changed = false;
    for (const g of groups) {
      if (g.parentId && out.has(g.parentId) && !out.has(g.id)) {
        out.add(g.id);
        changed = true;
      }
    }
  }
  return out;
}

export function FolderModal({
  group,
  snap,
  busy,
  onRename,
  onMove,
  onCreateChild,
  onDelete,
  onClose,
}: {
  group: VaultGroup;
  snap: VaultSnapshot;
  busy: boolean;
  onRename: (name: string) => Promise<void>;
  onMove: (newParentId: string) => Promise<void>;
  onCreateChild: (name: string) => Promise<void>;
  onDelete: () => Promise<void>;
  onClose: () => void;
}) {
  const [name, setName] = useState(group.name);
  const [parentId, setParentId] = useState(group.parentId ?? snap.rootGroupId);
  const [childName, setChildName] = useState("");
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [err, setErr] = useState("");

  const forbiddenMoveTargets = useMemo(
    () => collectSubtreeIds(snap.groups, group.id),
    [snap.groups, group.id],
  );
  const validParents = useMemo(
    () => snap.groups.filter((g) => !g.inRecycleBin && !forbiddenMoveTargets.has(g.id)),
    [snap.groups, forbiddenMoveTargets],
  );

  const run = async (fn: () => Promise<void>) => {
    setErr("");
    try {
      await fn();
      onClose();
    } catch (e) {
      setErr(failText(e));
    }
  };

  return (
    <div class="vault-modal-backdrop" role="dialog" aria-modal="true" aria-label="Manage folder">
      <div class="vault-modal">
        <div class="vault-modal-head">
          <h2>Folder: {group.name}</h2>
          <button type="button" class="btn sm secondary vault-touch" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        <div class="vault-field">
          <label for="fm-name">Rename</label>
          <div class="vault-secret-row">
            <input
              id="fm-name"
              type="text"
              value={name}
              onInput={(e) => setName((e.currentTarget as HTMLInputElement).value)}
            />
            <button
              type="button"
              class="btn sm primary vault-touch"
              disabled={busy || !name.trim() || name.trim() === group.name}
              onClick={() => run(() => onRename(name.trim()))}
            >
              Rename
            </button>
          </div>
        </div>

        <div class="vault-field">
          <label for="fm-move">Move into folder</label>
          <div class="vault-secret-row">
            <select
              id="fm-move"
              value={parentId}
              onChange={(e) => setParentId((e.currentTarget as HTMLSelectElement).value)}
            >
              {validParents.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.pathLabel}
                </option>
              ))}
            </select>
            <button
              type="button"
              class="btn sm secondary vault-touch"
              disabled={busy || parentId === (group.parentId ?? snap.rootGroupId)}
              onClick={() => run(() => onMove(parentId))}
            >
              Move
            </button>
          </div>
        </div>

        <div class="vault-field">
          <label for="fm-sub">New folder inside &ldquo;{group.name}&rdquo;</label>
          <div class="vault-secret-row">
            <input
              id="fm-sub"
              type="text"
              placeholder="Subfolder name"
              value={childName}
              onInput={(e) => setChildName((e.currentTarget as HTMLInputElement).value)}
            />
            <button
              type="button"
              class="btn sm secondary vault-touch"
              disabled={busy || !childName.trim()}
              onClick={() => run(() => onCreateChild(childName.trim()))}
            >
              <FolderPlus size={13} /> Add
            </button>
          </div>
        </div>

        <div class="vault-sep" />

        {!confirmDelete ? (
          <div>
            <button
              type="button"
              class="btn sm secondary vault-danger-btn vault-touch"
              disabled={busy}
              onClick={() => setConfirmDelete(true)}
            >
              <Trash2 size={13} /> Delete folder…
            </button>
          </div>
        ) : (
          <div class="vault-warn-box">
            {snap.recycleBinEnabled ? (
              <>
                Move <strong>{group.name}</strong> and its{" "}
                <strong>
                  {group.totalEntryCount} entr{group.totalEntryCount === 1 ? "y" : "ies"}
                </strong>{" "}
                to the Recycle Bin?
              </>
            ) : (
              <>
                Permanently delete <strong>{group.name}</strong> and its{" "}
                <strong>
                  {group.totalEntryCount} entr{group.totalEntryCount === 1 ? "y" : "ies"}
                </strong>
                ? This vault has no Recycle Bin.
              </>
            )}
            <div class="vault-row-actions">
              <button type="button" class="btn sm secondary vault-touch" onClick={() => setConfirmDelete(false)}>
                Cancel
              </button>
              <button
                type="button"
                class="btn sm secondary vault-danger-btn vault-touch"
                disabled={busy}
                onClick={() => run(onDelete)}
              >
                {busy ? "Deleting…" : "Confirm delete"}
              </button>
            </div>
          </div>
        )}

        {err && <div class="vault-error">{err}</div>}

        <div class="vault-modal-foot">
          <button type="button" class="btn secondary vault-touch" onClick={onClose}>
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
