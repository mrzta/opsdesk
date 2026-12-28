import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { Kdbx } from "kdbxweb"; // never at the moment of saving: after a release that file is gone
import {
  ArrowLeft,
  Check,
  Copy,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  Folder,
  KeyRound,
  Lock,
  Paperclip,
  Pencil,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Trash2,
  X,
} from "lucide-preact";
import { read } from "../../api";
import {
  addAttachmentToEntry,
  applyStrongKdf,
  clearEntryHistoryInDb,
  copyWithAutoClear,
  createGroupInDb,
  createVaultDb,
  deleteEntryFromDb,
  deleteGroupInDb,
  emptyRecycleBinInDb,
  extractSnapshot,
  getAttachmentBytes,
  getHistoryAttachmentBytes,
  inspectKdf,
  moveGroupInDb,
  openVaultDb,
  passwordStrength,
  removeAttachmentFromEntry,
  renameGroupInDb,
  restoreEntryFromBinInDb,
  restoreEntryHistoryInDb,
  restoreGroupFromBinInDb,
  safeHttpUrl,
  saveEntryToDb,
  saveVaultDb,
  STANDARD_FIELDS,
  totpCode,
  type EntryDraft,
} from "./crypto";
import {
  VaultConflictError,
  createVaultSlot,
  fetchVaultBlob,
  listVaults,
  putVaultBlob,
} from "./api";
import { BackupsModal } from "./backups-modal";
import { ExportImportModal } from "./export-modal";
import { FolderModal } from "./folder-modal";
import { GeneratorModal } from "./generator";
import { EntryHistoryModal } from "./history-modal";
import { downloadBinaryFile } from "./json-codec";
import { ChangePasswordModal } from "./password-modal";
import { confirmAction } from "./confirm";
import { UnlockCard } from "./unlock";
import { PageHead } from "../../page-head";
import { EntryList, EntryView, Folders, FolderSelect, folderPath, leafName, More, withSubfolders, type MenuLine } from "./browse";
import type { KdfInfo, VaultEntry, VaultEntryHistoryItem, VaultGroup, VaultSlot, VaultSnapshot } from "./types";
import { failText } from "../../crash";
import { guardLeave } from "../../router";
import "./vault.css";
import "./phone-vault.css";

type S3ConnSummary = { id: string; name: string };

const EMPTY_DRAFT = (groupId: string): EntryDraft => ({
  groupId,
  title: "",
  username: "",
  password: "",
  url: "",
  totp: "",
  totpField: "otp",
  notes: "",
  tags: [],
  favorite: false,
  expiresAt: null,
  customFields: [],
  attachments: [],
});

function formatBytes(n: number | null): string {
  if (n == null) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

const entryIn = (snap: VaultSnapshot | null, id: string) => snap?.entries.find((e) => e.id === id);

// KeePass files keep whole seconds, so the same version can differ in milliseconds before and after a reload.
const sameVersion = (a: string | undefined, b: string) => (a ?? "").slice(0, 19) === b.slice(0, 19);

function formatCountdown(secs: number): string {
  const m = Math.floor(Math.max(0, secs) / 60);
  const s = Math.max(0, secs) % 60;
  return `${m}:${String(s).padStart(2, "0")}`;
}

/** Isolates the 1 s countdown tick so VaultView does not re-render its entire tree every second. */
function useDeadlineLeft(deadlineRef: { current: number }): number {
  const readLeft = () => Math.max(0, Math.ceil((deadlineRef.current - Date.now()) / 1000));
  const [left, setLeft] = useState(readLeft);
  useEffect(() => {
    const tick = () => setLeft(readLeft());
    tick();
    const id = setInterval(tick, 1000);
    document.addEventListener("visibilitychange", tick);
    return () => {
      clearInterval(id);
      document.removeEventListener("visibilitychange", tick);
    };
  }, [deadlineRef]);
  return left;
}

function VaultLockCountdown({ deadlineRef }: { deadlineRef: { current: number } }) {
  const left = useDeadlineLeft(deadlineRef);
  return <span class="pw-num">{formatCountdown(left)}</span>;
}

function VaultLockWarning({
  deadlineRef,
  dirty,
  onStay,
}: {
  deadlineRef: { current: number };
  dirty: boolean;
  onStay: () => void;
}) {
  const left = useDeadlineLeft(deadlineRef);
  if (left <= 0 || left > 30) return null;
  return (
    <div class="vault-warn-box">
      Vault locks in {left}s{dirty ? " — unsaved edits will be discarded." : "."}{" "}
      <button type="button" class="btn sm primary" onClick={onStay}>
        Stay unlocked
      </button>
    </div>
  );
}

/** A save that ended after a lock: callers stop there, as for any failure, and nothing is said twice. */
class LockedSince extends Error {}

export function VaultView() {
  const [slots, setSlots] = useState<VaultSlot[]>([]);
  const [loadingSlots, setLoadingSlots] = useState(true);
  const [selectedId, setSelectedId] = useState("");
  const [slotErr, setSlotErr] = useState("");

  // Unlocked in-memory session (never written to browser storage)
  const dbRef = useRef<Kdbx | null>(null);
  const lastSavedBytesRef = useRef<ArrayBuffer | null>(null);
  const deadlineRef = useRef<number>(0);
  const openedModTimeRef = useRef<string>("");
  // What the form shows now: an entry id, "new:<n>" or "". A save that ends later leaves another form alone.
  const formRef = useRef("");
  const newFormsRef = useRef(0);
  const pendingMutationRef = useRef<((working: Kdbx) => unknown) | null>(null);
  const pendingEntrySaveRef = useRef<{ isEntrySave: boolean; draft?: EntryDraft; wasInBin?: boolean } | null>(null);
  const savingRef = useRef(false);
  const savedRef = useRef<Promise<void>>(Promise.resolve()); // over when the running save is
  // Raised by every lock. Work begun before it still finishes on the server, but puts nothing back here.
  const lockedRef = useRef(0);

  const [snap, setSnap] = useState<VaultSnapshot | null>(null);
  const [kdfInfo, setKdfInfo] = useState<KdfInfo | null>(null);
  const [etag, setEtag] = useState("none");
  const [unlockBusy, setUnlockBusy] = useState(false);
  const [unlockErr, setUnlockErr] = useState("");
  const [saving, setSaving] = useState(false);
  const [saveNotice, setSaveNotice] = useState("");
  const noticeTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const [actionErr, setActionErr] = useState("");
  const [conflictMsg, setConflictMsg] = useState("");
  const [entryConflict, setEntryConflict] = useState<{ title: string; remoteUser: string } | null>(null);

  // Browser state
  const [groupFilter, setGroupFilter] = useState<string>("all");
  const [query, setQuery] = useState("");
  const [entryId, setEntryId] = useState<string>("");
  const [draft, setDraft] = useState<EntryDraft | null>(null);
  const [dirty, setDirty] = useState(false);
  const [editing, setEditing] = useState(false);
  const [tagInput, setTagInput] = useState("");
  const [revealPw, setRevealPw] = useState(false);
  const [copiedField, setCopiedField] = useState("");
  const [clipTimer, setClipTimer] = useState(0);
  const [totp, setTotp] = useState<{ code: string; remaining: number } | null>(null);

  // Modals
  const [showCreate, setShowCreate] = useState(false);
  const [showGen, setShowGen] = useState(false);
  const [showExport, setShowExport] = useState(false);
  const [showBackups, setShowBackups] = useState(false);
  const [showChangePw, setShowChangePw] = useState(false);
  const [showHistory, setShowHistory] = useState(false);
  const [editingGroup, setEditingGroup] = useState<VaultGroup | null>(null);
  const [newGroupName, setNewGroupName] = useState("");
  const [showNewGroup, setShowNewGroup] = useState(false);
  const [newCfName, setNewCfName] = useState("");
  const [cfErr, setCfErr] = useState("");
  const [binSelected, setBinSelected] = useState<Set<string>>(new Set());
  const [confirmEmptyBin, setConfirmEmptyBin] = useState(false);
  const [pwChangedElsewhere, setPwChangedElsewhere] = useState(false);

  const selectedSlot = useMemo(
    () => slots.find((s) => s.id === selectedId) ?? slots[0] ?? null,
    [slots, selectedId],
  );

  const loadSlots = useCallback(async () => {
    setLoadingSlots(true);
    setSlotErr("");
    try {
      const list = await listVaults();
      setSlots(list);
      setSelectedId((prev) => (prev && list.some((x) => x.id === prev) ? prev : list[0]?.id ?? ""));
    } catch (e) {
      setSlotErr(failText(e));
    } finally {
      setLoadingSlots(false);
    }
  }, []);

  useEffect(() => {
    loadSlots();
  }, [loadSlots]);

  const lockVault = useCallback(async (force = false) => {
    const ask = savingRef.current ? "A save is still running and will finish. Lock this vault now?" : "You have unsaved changes. Lock this vault and discard them?";
    if (!force && dirty && !(await confirmAction("Lock vault", ask, "Lock", true))) {
      return;
    }
    lockedRef.current++;
    setUnlockBusy(false);
    setEditing(false);
    dbRef.current = null;
    lastSavedBytesRef.current = null;
    deadlineRef.current = 0;
    openedModTimeRef.current = "";
    formRef.current = "";
    pendingMutationRef.current = null;
    pendingEntrySaveRef.current = null;
    setSnap(null);
    setKdfInfo(null);
    setDraft(null);
    setDirty(false);
    setEntryId("");
    setRevealPw(false);
    setTotp(null);
    setShowExport(false);
    setShowBackups(false);
    setShowChangePw(false);
    setShowHistory(false);
    setEditingGroup(null);
    setBinSelected(new Set());
    setConfirmEmptyBin(false);
    setPwChangedElsewhere(false);
    setConflictMsg("");
    setEntryConflict(null);
    setActionErr("");
    setSaveNotice("");
    setUnlockErr("");
    setQuery("");
    setTagInput("");
    setNewCfName("");
    setCfErr("");
    setNewGroupName("");
    setCopiedField("");
    setClipTimer(0);
  }, [dirty]);

  // Warn before leaving tab with unsaved edits
  useEffect(() => {
    if (!dirty) return;
    const onUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = "";
    };
    window.addEventListener("beforeunload", onUnload);
    return () => window.removeEventListener("beforeunload", onUnload);
  }, [dirty]);

  // The same before another page of OpsDesk is opened, or Back: the open vault goes with this page.
  useEffect(() => {
    if (!dirty) return;
    return guardLeave(() => {
      const ask = savingRef.current ? "A save is still running and will finish. Leave this page now?" : "You have unsaved changes. Leave this page and discard them?";
      return confirmAction("Leave Passwords", ask, "Leave", true);
    });
  }, [dirty]);

  // Wall-clock deadline auto-lock (works reliably even after sleep / background tab throttling)
  useEffect(() => {
    if (!snap || !selectedSlot) return;
    const secs = selectedSlot.auto_lock_secs || 300;
    deadlineRef.current = Date.now() + secs * 1000;
    const reset = () => {
      // Never extend an already-expired deadline (e.g., first tap after device sleep).
      if (deadlineRef.current > 0 && Date.now() >= deadlineRef.current) {
        lockVault(true);
        return;
      }
      deadlineRef.current = Date.now() + secs * 1000;
    };
    const check = () => {
      if (deadlineRef.current > 0 && Date.now() >= deadlineRef.current) {
        lockVault(true);
      }
    };
    const id = setInterval(check, 1000);
    window.addEventListener("pointerdown", reset, { passive: true });
    window.addEventListener("keydown", reset, { passive: true });
    document.addEventListener("visibilitychange", check);
    return () => {
      clearInterval(id);
      window.removeEventListener("pointerdown", reset);
      window.removeEventListener("keydown", reset);
      document.removeEventListener("visibilitychange", check);
    };
  }, [snap !== null, selectedSlot?.id, selectedSlot?.auto_lock_secs, lockVault]);

  useEffect(() => () => {
    if (noticeTimerRef.current) clearTimeout(noticeTimerRef.current);
  }, []);

  // Clipboard countdown badge (actual clearing runs in module-level timer inside crypto.ts)
  useEffect(() => {
    if (clipTimer <= 0) return;
    const t = setTimeout(() => setClipTimer((c) => Math.max(0, c - 1)), 1000);
    return () => clearTimeout(t);
  }, [clipTimer]);

  // Hide revealed password when switching entries
  useEffect(() => {
    setRevealPw(false);
  }, [entryId]);

  // Live local TOTP code
  const activeTotpRaw = draft?.totp ?? "";
  useEffect(() => {
    if (!snap || !activeTotpRaw.trim()) {
      setTotp(null);
      return;
    }
    let alive = true;
    const tick = async () => {
      const r = await totpCode(activeTotpRaw);
      if (alive) setTotp(r ? { code: r.code, remaining: r.remaining } : null);
    };
    tick();
    const id = setInterval(tick, 1000);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, [snap, activeTotpRaw]);

  // Fill the form from an entry, remembering which version of it the edits start from.
  const showEntry = (e: VaultEntry) => {
    openedModTimeRef.current = e.updatedAt;
    formRef.current = e.id;
    setCfErr("");
    setTagInput(e.tags.filter((t) => t.toLowerCase() !== "favorite").join(", "));
    setDraft({
      id: e.id,
      groupId: e.groupId,
      title: e.title,
      username: e.username,
      password: e.password,
      url: e.url,
      totp: e.totp,
      totpField: e.totpField,
      notes: e.notes,
      tags: e.tags,
      favorite: e.favorite,
      expiresAt: e.expiresAt,
      customFields: e.customFields.map((c) => ({ ...c })),
      attachments: e.attachments.map((a) => ({ ...a })),
    });
    setDirty(false);
    setEditing(false);
  };

  const closeEntry = () => {
    setEditing(false);
    openedModTimeRef.current = "";
    formRef.current = "";
    setEntryId("");
    setDraft(null);
    setDirty(false);
  };

  // After our own change is stored: the open form starts from the new version, unless another device had
  // already changed the entry (`before` is what the change was applied to). Saving then asks which to keep.
  const followOwnChange = (before: VaultSnapshot | null, after: VaultSnapshot, id: string | undefined) => {
    if (id && formRef.current === id && sameVersion(entryIn(before, id)?.updatedAt, openedModTimeRef.current)) {
      openedModTimeRef.current = entryIn(after, id)?.updatedAt ?? openedModTimeRef.current;
    }
  };

  /** Mark a save as running; call the answer when it is over. */
  const startSave = () => {
    let over = () => {};
    savedRef.current = new Promise<void>((ok) => (over = ok));
    savingRef.current = true;
    setSaving(true);
    return () => {
      savingRef.current = false;
      setSaving(false);
      over();
    };
  };
  const say = (text: string, ms = 5000) => {
    if (noticeTimerRef.current) clearTimeout(noticeTimerRef.current);
    setSaveNotice(text);
    noticeTimerRef.current = setTimeout(() => {
      noticeTimerRef.current = null;
      setSaveNotice("");
    }, ms);
  };
  const notSaved = (vault: string, why: string) => setActionErr(`"${vault}" was locked while saving, and the change was not saved. ${why}`);

  /** A change still waiting after "Changed elsewhere" is not replaced by another one: it would be lost.
   * Saving the same entry again is the same change. */
  const stillWaiting = (next?: { draft?: EntryDraft }): string => {
    if (!pendingMutationRef.current) return "";
    const waiting = pendingEntrySaveRef.current?.draft;
    if (waiting && next?.draft && (waiting.id ?? "") === (next.draft.id ?? "")) return "";
    const why = entryConflict ? "First choose which version to keep." : "Press Merge & save first. An earlier change is still waiting.";
    setActionErr(why);
    return why;
  };

  /** The person threw their edits away: a save of them that is still waiting goes too. */
  const dropEdits = () => {
    if (!pendingEntrySaveRef.current) return;
    pendingMutationRef.current = null;
    pendingEntrySaveRef.current = null;
    setConflictMsg("");
    setEntryConflict(null);
    setActionErr("");
  };

  // Atomic mutation helper: works on a clone of the last saved DB so failed uploads NEVER corrupt in-memory state.
  // On 409 Conflict, keeps the pending mutation so "Merge & save" replays the exact action onto the remote DB.
  const mutateAndSave = useCallback(
    async <T,>(
      mutate: (working: Kdbx) => T | Promise<T>,
      entryMeta?: { isEntrySave: boolean; draft?: EntryDraft; wasInBin?: boolean; once?: boolean },
    ): Promise<T> => {
      const curDb = dbRef.current;
      const baseBytes = lastSavedBytesRef.current;
      if (!selectedSlot || !curDb || !baseBytes) {
        throw new Error("Vault is locked.");
      }
      if (savingRef.current) throw new Error("A save is already in progress.");
      const waiting = stillWaiting(entryMeta);
      if (waiting) throw new Error(waiting);
      const done = startSave();
      const session = lockedRef.current;
      const name = selectedSlot.name;
      setActionErr("");
      setConflictMsg("");
      setEntryConflict(null);
      pendingMutationRef.current = mutate;
      pendingEntrySaveRef.current = entryMeta ?? null;
      try {
        const working = await Kdbx.load(baseBytes.slice(0), curDb.credentials);
        const result = await mutate(working);
        const outBytes = await saveVaultDb(working);
        const saved = await putVaultBlob(selectedSlot.id, outBytes, { ifMatch: etag });
        if (session !== lockedRef.current) {
          say(`Saved in "${name}" after it was locked`);
          loadSlots();
          throw new LockedSince(); // the caller must not fill the screen again
        }
        dbRef.current = working;
        lastSavedBytesRef.current = outBytes;
        pendingMutationRef.current = null;
        pendingEntrySaveRef.current = null;
        const newSnap = extractSnapshot(working);
        followOwnChange(snap, newSnap, entryMeta?.draft?.id ?? draft?.id);
        setEtag(saved.etag);
        setSnap(newSnap);
        setKdfInfo(inspectKdf(working));
        say("Saved", 2500);
        loadSlots();
        return result;
      } catch (e) {
        if (session !== lockedRef.current) {
          if (!(e instanceof LockedSince)) notSaved(name, failText(e));
        } else if (e instanceof VaultConflictError) {
          setConflictMsg(e.message);
          if (entryMeta?.once) {
            pendingMutationRef.current = null;
            pendingEntrySaveRef.current = null;
          }
        } else {
          pendingMutationRef.current = null;
          pendingEntrySaveRef.current = null;
          setActionErr(failText(e));
        }
        throw e;
      } finally {
        done();
      }
    },
    [selectedSlot, etag, loadSlots, snap, draft?.id, entryConflict],
  );

  // Merge ONLY the pending mutation onto the latest remote .kdbx on 409 Conflict.
  // Never writes an untouched draft over newer remote data.
  const mergeWithRemote = async (choice?: "mine" | "remote") => {
    const curDb = dbRef.current;
    let pending = pendingMutationRef.current;
    let meta = pendingEntrySaveRef.current;
    if (!selectedSlot || !curDb || savingRef.current) return;
    const done = startSave();
    const session = lockedRef.current;
    const locked = () => session !== lockedRef.current;
    const name = selectedSlot.name;
    const opened = openedModTimeRef.current; // a lock forgets it while this save is still running
    const form = formRef.current;
    // The form is only refilled when it still shows the entry that is being saved.
    const same = Boolean(meta?.draft && draft && (meta.draft.id ?? "") === (draft.id ?? ""));
    if (meta?.draft && draft && same && dirty) {
      // What was typed since Save was pressed is saved too.
      const latest = { ...draft, tags: tagInput.split(",").map((t) => t.trim()).filter(Boolean) };
      const wasInBin = Boolean(meta.wasInBin);
      meta = { ...meta, draft: latest };
      pending = (working: Kdbx) => saveEntryToDb(working, latest, wasInBin);
      pendingMutationRef.current = pending;
      pendingEntrySaveRef.current = meta;
    }
    setActionErr("");
    try {
      const { data: remoteData, etag: remoteTag } = await fetchVaultBlob(selectedSlot.id);
      if (!remoteData) {
        if (locked()) return choice === "remote" ? undefined : notSaved(name, "The vault file no longer exists.");
        setActionErr("The remote vault file no longer exists.");
        return;
      }
      let remoteDb: Kdbx;
      try {
        remoteDb = await Kdbx.load(remoteData, curDb.credentials);
      } catch (openErr) {
        const code = (openErr as { code?: string })?.code;
        const msg = openErr instanceof Error ? openErr.message : String(openErr);
        if (!locked() && (code === "InvalidKey" || /InvalidKey/i.test(msg))) {
          pendingMutationRef.current = null;
          pendingEntrySaveRef.current = null;
          setConflictMsg("");
          setEntryConflict(null);
          setPwChangedElsewhere(true);
          setActionErr("");
          return;
        }
        throw openErr;
      }
      const remoteSnap = extractSnapshot(remoteDb);
      if (locked()) {
        if (choice === "remote") return;
        const there = meta?.isEntrySave && meta.draft?.id && !choice ? remoteSnap.entries.find((e) => e.id === meta.draft!.id) : null;
        // Nobody can be asked any more which version to keep, so nothing is written over.
        if (there === undefined || (there && (there.inRecycleBin && !meta!.wasInBin || !sameVersion(there.updatedAt, opened)))) {
          return notSaved(name, "The entry was also changed on another device.");
        }
      }

      // If the same entry changed on both sides (or was deleted/binned), tell the user clearly.
      if (meta?.isEntrySave && meta.draft?.id && !choice) {
        const remoteEntry = remoteSnap.entries.find((e) => e.id === meta.draft!.id);
        if (!remoteEntry) {
          pendingMutationRef.current = null;
          pendingEntrySaveRef.current = null;
          setConflictMsg("");
          setActionErr("This entry was deleted on another device. Nothing was saved.");
          return;
        }
        if (remoteEntry.inRecycleBin && !meta.wasInBin) {
          pendingMutationRef.current = null;
          pendingEntrySaveRef.current = null;
          setConflictMsg("");
          setActionErr("This entry was moved to the Recycle Bin on another device. Nothing was saved.");
          return;
        }
        if (!sameVersion(remoteEntry.updatedAt, openedModTimeRef.current)) {
          setEntryConflict({
            title: remoteEntry.title,
            remoteUser: remoteEntry.username,
          });
          return;
        }
      }

      if (choice === "remote") {
        // Keep the remote version of this entry and drop our local pending save.
        dbRef.current = remoteDb;
        lastSavedBytesRef.current = remoteData;
        pendingMutationRef.current = null;
        pendingEntrySaveRef.current = null;
        setEtag(remoteTag);
        setSnap(remoteSnap);
        setKdfInfo(inspectKdf(remoteDb));
        const remoteEntry = meta?.draft?.id
          ? remoteSnap.entries.find((e) => e.id === meta.draft!.id)
          : undefined;
        const still = same && formRef.current === form;
        if (still && remoteEntry) showEntry(remoteEntry);
        else if (still) closeEntry();
        setConflictMsg("");
        setEntryConflict(null);
        say("Kept the other version", 3000);
        loadSlots();
        return;
      }

      let result: unknown = undefined;
      if (pending) {
        try {
          result = await pending(remoteDb);
        } catch (e) {
          // Refused on the newer file. An entry's text stays in the form to be saved again; anything else is
          // dropped, so that it does not block the next change. Merge & save then only catches up.
          if (!meta?.isEntrySave && !locked()) {
            pendingMutationRef.current = null;
            pendingEntrySaveRef.current = null;
          }
          throw e;
        }
      }
      const mergedBytes = await saveVaultDb(remoteDb);
      const saved = await putVaultBlob(selectedSlot.id, mergedBytes, { ifMatch: remoteTag });
      if (locked()) {
        say(`Saved in "${name}" after it was locked`);
        return void loadSlots();
      }
      const newSnap = extractSnapshot(remoteDb);
      dbRef.current = remoteDb;
      lastSavedBytesRef.current = mergedBytes;
      pendingMutationRef.current = null;
      pendingEntrySaveRef.current = null;
      setEtag(saved.etag);
      setSnap(newSnap);
      setKdfInfo(inspectKdf(remoteDb));
      if (formRef.current !== form) {
        // Another entry was opened while this was saving: its form is left alone.
      } else if (meta?.isEntrySave && meta.draft) {
        const savedId = typeof result === "string" ? result : meta.draft.id ?? "";
        const fresh = newSnap.entries.find((e) => e.id === savedId);
        if (same) {
          if (savedId) {
            formRef.current = savedId;
            setEntryId(savedId);
            setDraft({ ...meta.draft, id: savedId });
          }
          if (fresh) openedModTimeRef.current = fresh.updatedAt;
          setDirty(false);
          setEditing(false);
        }
      } else if (draft?.id && !dirty) {
        // Another device may have changed the entry that is open: show it as it is now.
        const now = entryIn(newSnap, draft.id);
        if (now && !now.inRecycleBin) showEntry(now);
        else closeEntry();
      } else {
        followOwnChange(remoteSnap, newSnap, draft?.id);
      }
      setConflictMsg("");
      setEntryConflict(null);
      say("Merged and saved", 3000);
      loadSlots();
    } catch (e) {
      if (locked()) {
        if (choice !== "remote") notSaved(name, failText(e));
      } else if (e instanceof VaultConflictError) {
        setConflictMsg(e.message);
      } else {
        setActionErr(failText(e));
      }
    } finally {
      done();
    }
  };

  const upgradeWeakKdf = async () => {
    try {
      await mutateAndSave((working) => {
        applyStrongKdf(working);
      });
      say("Upgraded encryption to Argon2id (64 MiB)");
    } catch {
      /* error already displayed */
    }
  };

  const handleUnlockPassword = async (password: string, keyfile: Uint8Array | null, isCreate: boolean) => {
    if (!selectedSlot) return;
    setUnlockBusy(true);
    setUnlockErr("");
    const session = lockedRef.current;
    try {
      await savedRef.current; // a save from before a lock ends first, so the file read here holds it
      if (session !== lockedRef.current) return;
      if (isCreate) {
        const db = await createVaultDb(selectedSlot.name, password, keyfile);
        const buf = await saveVaultDb(db);
        const saved = await putVaultBlob(selectedSlot.id, buf, { createOnly: true });
        if (session !== lockedRef.current) return void loadSlots();
        dbRef.current = db;
        lastSavedBytesRef.current = buf;
        setEtag(saved.etag);
        setSnap(extractSnapshot(db));
        setKdfInfo(inspectKdf(db));
        loadSlots();
      } else {
        const { data, etag: remoteTag } = await fetchVaultBlob(selectedSlot.id);
        if (session !== lockedRef.current) return;
        if (!data) {
          setUnlockErr("This vault has no file yet. Reload to create one.");
          return;
        }
        const db = await openVaultDb(data, password, keyfile);
        if (session !== lockedRef.current) return;
        dbRef.current = db;
        lastSavedBytesRef.current = data;
        setEtag(remoteTag);
        setSnap(extractSnapshot(db));
        setKdfInfo(inspectKdf(db));
      }
    } catch (e) {
      if (session !== lockedRef.current) {
        if (isCreate) setActionErr(`The vault "${selectedSlot.name}" was not created. ${failText(e)}`);
      } else if (e instanceof VaultConflictError) {
        setUnlockErr("A vault was just created in this slot by another tab or device. Reload the page to open it.");
        loadSlots();
      } else {
        setUnlockErr(e instanceof Error ? e.message : "Wrong master password or keyfile.");
      }
    } finally {
      if (session === lockedRef.current) setUnlockBusy(false);
    }
  };

  const handleImportKdbx = async (file: File, password: string, keyfile: Uint8Array | null) => {
    if (!selectedSlot) return;
    setUnlockBusy(true);
    setUnlockErr("");
    const session = lockedRef.current;
    try {
      const buf = await file.arrayBuffer();
      const db = await openVaultDb(buf, password, keyfile);
      const saved = await putVaultBlob(selectedSlot.id, buf, { createOnly: true });
      if (session !== lockedRef.current) return void loadSlots();
      dbRef.current = db;
      lastSavedBytesRef.current = buf;
      setEtag(saved.etag);
      setSnap(extractSnapshot(db));
      setKdfInfo(inspectKdf(db));
      loadSlots();
    } catch (e) {
      if (session !== lockedRef.current) {
        setActionErr(`The file was not imported into "${selectedSlot.name}". ${failText(e)}`);
      } else if (e instanceof VaultConflictError) {
        setUnlockErr("A vault already exists in this slot. Reload to open it instead of overwriting.");
        loadSlots();
      } else {
        setUnlockErr(e instanceof Error ? e.message : "Could not open that .kdbx file.");
      }
    } finally {
      if (session === lockedRef.current) setUnlockBusy(false);
    }
  };

  const filteredEntries = useMemo(() => {
    if (!snap) return [];
    const q = query.trim().toLowerCase();
    const soon = Date.now() + 14 * 86400 * 1000;
    const inside = snap.groups.some((g) => g.id === groupFilter) ? withSubfolders(snap, groupFilter) : null;
    const found = snap.entries.filter((e) => {
      if (groupFilter === "recycle") {
        if (!e.inRecycleBin) return false;
      } else if (groupFilter === "all") {
        if (e.inRecycleBin) return false;
      } else if (groupFilter === "favorites") {
        if (e.inRecycleBin || !e.favorite) return false;
      } else if (groupFilter === "expiring") {
        if (e.inRecycleBin || !e.expiresAt || new Date(e.expiresAt).getTime() > soon) return false;
      } else if (e.inRecycleBin || !inside?.has(e.groupId)) {
        return false;
      }
      if (!q) return true;
      return (
        e.title.toLowerCase().includes(q) ||
        e.username.toLowerCase().includes(q) ||
        e.url.toLowerCase().includes(q) ||
        e.tags.some((t) => t.toLowerCase().includes(q))
      );
    });
    return found.sort((a, b) => a.title.localeCompare(b.title, undefined, { sensitivity: "base", numeric: true }));
  }, [snap, groupFilter, query]);

  const updateDraft = (next: EntryDraft) => {
    setDraft(next);
    setDirty(true);
  };

  const selectEntry = (e: VaultEntry) => {
    const show = () => {
      dropEdits();
      setEntryId(e.id);
      showEntry(e);
    };
    if (!dirty) return show();
    void confirmAction("Discard changes", "Discard unsaved changes to this entry?", "Discard", true).then((yes) => {
      if (yes) show();
    });
  };

  const startNewEntry = () => {
    if (!snap) return;
    const start = () => {
      const defaultGid =
        groupFilter !== "all" && groupFilter !== "favorites" && groupFilter !== "expiring" && groupFilter !== "recycle"
          ? groupFilter
          : snap.groups.find((g) => g.id !== snap.rootGroupId && !g.inRecycleBin)?.id ?? snap.rootGroupId;
      dropEdits();
      setEntryId("new");
      openedModTimeRef.current = "";
      formRef.current = `new:${++newFormsRef.current}`;
      setCfErr("");
      setTagInput("");
      setDraft(EMPTY_DRAFT(defaultGid));
      setDirty(false);
      setEditing(true);
    };
    if (!dirty) return start();
    void confirmAction("Discard changes", "Discard unsaved changes to this entry?", "Discard", true).then((yes) => {
      if (yes) start();
    });
  };

  const saveDraft = async () => {
    if (!draft) return;
    const parsedTags = tagInput
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean);
    const toSave: EntryDraft = { ...draft, tags: parsedTags };
    const current = draft.id ? entryIn(snap, draft.id) : undefined;
    const wasInBin = Boolean(current?.inRecycleBin);
    const mutate = (working: Kdbx) => saveEntryToDb(working, toSave, wasInBin);
    const meta = { isEntrySave: true, draft: toSave, wasInBin };
    // A merge can bring in a newer version of this entry while it is being edited: ask before replacing it.
    if (current && !sameVersion(current.updatedAt, openedModTimeRef.current)) {
      if (stillWaiting(meta)) return;
      pendingMutationRef.current = mutate;
      pendingEntrySaveRef.current = meta;
      setEntryConflict({ title: current.title, remoteUser: current.username });
      return;
    }
    const form = formRef.current;
    try {
      const id = await mutateAndSave(mutate, meta);
      if (formRef.current !== form) return; // another entry was opened meanwhile
      formRef.current = id;
      if (!draft.id) openedModTimeRef.current = entryIn(extractSnapshot(dbRef.current!), id)?.updatedAt ?? "";
      setEntryId(id);
      setDraft({ ...toSave, id });
      setDirty(false);
      setEditing(false);
    } catch {
      /* error shown in banner; in-memory DB stayed untouched and pending mutation is kept for 409 merge */
    }
  };

  const deleteDraft = async (permanent: boolean) => {
    if (!draft?.id) return;
    if (permanent && !(await confirmAction("Delete permanently", "Delete this entry permanently? This cannot be undone.", "Delete forever", true))) return;
    try {
      const id = draft.id;
      await mutateAndSave((working) => deleteEntryFromDb(working, id, permanent));
      closeEntry();
    } catch {
      /* error shown in banner */
    }
  };

  const addGroup = async () => {
    const name = newGroupName.trim();
    if (!name) return;
    try {
      await mutateAndSave((working) => createGroupInDb(working, name));
      setNewGroupName("");
      setShowNewGroup(false);
    } catch {
      /* error shown in banner */
    }
  };

  const onAddAttachment = async (e: Event) => {
    const input = e.currentTarget as HTMLInputElement;
    const f = input.files?.[0];
    if (!f || !draft?.id) return;
    if (f.size > 4 * 1024 * 1024) {
      setActionErr("Attachments must be smaller than 4 MiB.");
      input.value = "";
      return;
    }
    const bytes = new Uint8Array(await f.arrayBuffer());
    try {
      await mutateAndSave((working) => addAttachmentToEntry(working, draft.id!, f.name, bytes));
      // Only the list of files changes: another entry may be open by now, and typed text stays.
      setDraft((d) => d && d.id === draft.id ? { ...d, attachments: [...d.attachments.filter((a) => a.name !== f.name), { name: f.name, size: bytes.byteLength }] } : d);
    } catch {
      /* error shown */
    }
    input.value = "";
  };

  const onRemoveAttachment = async (name: string) => {
    if (!draft?.id) return;
    try {
      await mutateAndSave((working) => removeAttachmentFromEntry(working, draft.id!, name));
      setDraft((d) => d && d.id === draft.id ? { ...d, attachments: d.attachments.filter((a) => a.name !== name) } : d);
    } catch {
      /* error shown */
    }
  };

  const onDownloadAttachment = (name: string) => {
    if (!dbRef.current || !draft?.id) return;
    const bytes = getAttachmentBytes(dbRef.current, draft.id, name);
    if (!bytes) {
      setActionErr("Could not read attachment.");
      return;
    }
    downloadBinaryFile(name, bytes, "application/octet-stream");
  };

  const copySecret = async (label: string, value: string, autoClear: boolean) => {
    const ok = await copyWithAutoClear(value, autoClear ? 30 : 0);
    if (ok) {
      setActionErr("");
      setCopiedField(label);
      setTimeout(() => setCopiedField(""), 1800);
      if (autoClear) setClipTimer(30);
    } else {
      setActionErr("Could not copy to the clipboard. Check the phone's clipboard permission.");
    }
  };

  const onDownloadHistoryAttachment = (historyIndex: number, name: string) => {
    if (!dbRef.current || !draft?.id) return;
    const bytes = getHistoryAttachmentBytes(dbRef.current, draft.id, historyIndex, name);
    if (!bytes) {
      setActionErr("Could not read attachment from that older version.");
      return;
    }
    downloadBinaryFile(name, bytes, "application/octet-stream");
  };

  const onRestoreHistory = async (item: VaultEntryHistoryItem) => {
    if (!draft?.id) return;
    if (dirty) throw new Error("This entry has unsaved changes. Save them first, then restore the older version.");
    const id = draft.id;
    const outcome = await mutateAndSave((working) =>
      restoreEntryHistoryInDb(working, id, item.index, item.updatedAt),
    );
    if (outcome === "unchanged") {
      say("Version matches current entry — nothing changed", 2500);
      return;
    }
    const freshSnap = extractSnapshot(dbRef.current!);
    const freshEntry = entryIn(freshSnap, id);
    if (freshEntry) showEntry(freshEntry);
    say("Restored older version", 2500);
  };

  const onClearHistory = async () => {
    if (!draft?.id) return;
    const id = draft.id;
    await mutateAndSave((working) => clearEntryHistoryInDb(working, id));
    say("History cleared", 2500);
  };

  const onRestoreFromBin = async (ids: string[]) => {
    if (ids.length === 0) return;
    try {
      const restored = await mutateAndSave((working) => {
        let count = 0;
        let lastFolder = "";
        for (const id of ids) {
          lastFolder = restoreEntryFromBinInDb(working, id);
          count++;
        }
        return { count, lastFolder };
      });
      setBinSelected(new Set());
      if (draft?.id && ids.includes(draft.id)) closeEntry();
      say(
        restored.count === 1
          ? `Restored to ${restored.lastFolder}`
          : `Restored ${restored.count} entries`,
        3000,
      );
    } catch {
      /* error shown in banner */
    }
  };

  const onRestoreFolderFromBin = async (gid: string) => {
    try {
      const folderName = await mutateAndSave((working) => restoreGroupFromBinInDb(working, gid));
      say(`Restored folder to ${folderName}`, 3000);
    } catch {
      /* error shown in banner */
    }
  };

  const onEmptyRecycleBin = async () => {
    if (!snap) return;
    // Exactly what is on screen now, also if this is replayed later on a newer file.
    const seen = new Set([...binEntries, ...snap.groups.filter((g) => g.inRecycleBin && !g.isRecycleBin)].map((x) => x.id));
    try {
      const count = await mutateAndSave((working) => emptyRecycleBinInDb(working, seen));
      setConfirmEmptyBin(false);
      setBinSelected(new Set());
      if (groupFilter === "recycle") closeEntry();
      say(`Emptied Recycle Bin (${count} entr${count === 1 ? "y" : "ies"})`, 3000);
    } catch {
      /* error shown in banner */
    }
  };

  const activeEntry = useMemo(
    () => (draft?.id && snap ? entryIn(snap, draft.id) ?? null : null),
    [snap, draft?.id],
  );
  const binEntries = useMemo(
    () => (snap ? snap.entries.filter((e) => e.inRecycleBin) : []),
    [snap],
  );
  const binTopFolders = useMemo(
    () =>
      snap && snap.recycleBinId
        ? snap.groups.filter((g) => g.inRecycleBin && !g.isRecycleBin && g.parentId === snap.recycleBinId)
        : [],
    [snap],
  );

  const strength = passwordStrength(draft?.password ?? "");
  const strengthW =
    strength.score >= 90 ? "w-100" : strength.score >= 65 ? "w-75" : strength.score >= 40 ? "w-50" : "w-25";
  const safeUrl = safeHttpUrl(draft?.url ?? "");

  const folderNames = useMemo(() => new Map((snap?.groups ?? []).map((g) => [g.id, g.id === snap?.rootGroupId ? "" : folderPath(g)])), [snap]);
  const folder = snap?.groups.find((g) => g.id === groupFilter);
  const listName = { all: "All passwords", favorites: "Favourites", expiring: "Expiring soon", recycle: "Recycle Bin" }[groupFilter] ?? (folder ? leafName(folder) : "All passwords");
  const stopEditing = () => {
    const back = () => {
      dropEdits();
      if (activeEntry) showEntry(activeEntry);
      else closeEntry();
    };
    if (!dirty) return back();
    void confirmAction("Discard changes", "Discard unsaved changes to this entry?", "Discard", true).then((yes) => {
      if (yes) back();
    });
  };
  const leaveEntry = () => {
    const leave = () => {
      dropEdits();
      closeEntry();
    };
    if (!dirty) return leave();
    void confirmAction("Discard changes", "Discard unsaved changes to this entry?", "Discard", true).then((yes) => {
      if (yes) leave();
    });
  };
  const binWord = activeEntry?.inRecycleBin || !snap?.recycleBinEnabled ? "Delete forever" : "Move to Recycle Bin";
  const menu: MenuLine[] = [
    { label: "Password generator", onPick: () => setShowGen(true) },
    ...(snap ? [
      { label: "New folder", onPick: () => setShowNewGroup(true) },
      { label: "Export or import", onPick: () => setShowExport(true) },
      { label: "Change master password", onPick: () => setShowChangePw(true) },
    ] : []),
    ...(selectedSlot ? [{ label: "Backups", onPick: () => setShowBackups(true) }] : []),
    { label: "New vault", onPick: () => setShowCreate(true) },
  ];
  const about = [
    selectedSlot ? (selectedSlot.source === "s3" ? `Kept in S3: ${selectedSlot.s3_bucket}/${selectedSlot.s3_key}` : `Kept on this server, ${formatBytes(selectedSlot.size)}`) : "",
    kdfInfo ? `Protected with ${kdfInfo.alg}${kdfInfo.memoryMiB ? `, ${kdfInfo.memoryMiB} MiB` : ""}` : "",
  ];

  return (
    <div class="vault-page">
      <PageHead
        title="Passwords"
        status={<span role="status">{saveNotice || (clipTimer > 0 ? `Copied. The clipboard is cleared in ${clipTimer} s.` : copiedField ? "Copied." : "Only this device can open the vault. The server keeps it encrypted.")}</span>}
        actions={
        <div class="pw-actions">
          {slots.length > 1 && (
            <select
              class="pw-slot"
              aria-label="Vault"
              value={selectedSlot?.id ?? ""}
              onChange={(e) => {
                const select = e.currentTarget;
                const next = select.value;
                const ask = savingRef.current ? "A save is still running and will finish. Switch vaults now?" : "Discard unsaved changes and switch vaults?";
                const swap = () => {
                  void lockVault(true);
                  if (next) setSelectedId(next);
                };
                if (!dirty) return swap();
                void confirmAction("Switch vaults", ask, "Discard and switch", true).then((yes) => {
                  if (yes) swap();
                  else select.value = selectedSlot?.id ?? "";
                });
              }}
            >
              {slots.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
            </select>
          )}
          {snap && (
            <button type="button" class="pw-quiet" title="Locks by itself when nothing is used" onClick={() => void lockVault(false)}>
              <Lock size={15} aria-hidden="true" /> Lock <VaultLockCountdown deadlineRef={deadlineRef} />
            </button>
          )}
          {snap && (
            <button type="button" class="pw-new" onClick={startNewEntry}>
              <Plus size={16} aria-hidden="true" /> New password
            </button>
          )}
          <More label="More" lines={menu} about={about} />
        </div>
        }
      />
      <div class="vault-body">

      {kdfInfo?.isWeak && snap && (
        <div class="vault-warn-box">
          This vault uses older protection ({kdfInfo.alg}
          {kdfInfo.memoryMiB ? `, ${kdfInfo.memoryMiB} MiB` : ""}).{" "}
          <button type="button" class="btn sm primary" disabled={saving} onClick={upgradeWeakKdf}>
            Upgrade to Argon2id (64 MiB)
          </button>
        </div>
      )}

      {snap && (
        <VaultLockWarning
          deadlineRef={deadlineRef}
          dirty={dirty}
          onStay={() => {
            const secs = selectedSlot?.auto_lock_secs || 300;
            deadlineRef.current = Date.now() + secs * 1000;
          }}
        />
      )}

      {pwChangedElsewhere && (
        <div class="vault-warn-box" role="alert">
          <strong>The master password was changed on another device.</strong> Lock and unlock with the new one.
          Your unsaved text stays below so you can copy it first.
          <div class="vault-row-actions">
            <button type="button" class="btn sm primary vault-touch" onClick={() => lockVault(true)}>
              <Lock size={13} /> Lock now
            </button>
          </div>
        </div>
      )}
      {slotErr && <div class="vault-error">{slotErr}</div>}
      {actionErr && <div class="vault-error">{actionErr}</div>}
      {entryConflict && (
        <div class="vault-warn-box">
          <strong>&ldquo;{entryConflict.title}&rdquo; changed on another device too.</strong>
          <div class="vault-entry-sub">Username there: {entryConflict.remoteUser || "(empty)"}</div>
          <div class="vault-row-actions">
            <button type="button" class="btn sm primary vault-touch" disabled={saving} onClick={() => mergeWithRemote("mine")}>
              Keep my version
            </button>
            <button type="button" class="btn sm secondary vault-touch" disabled={saving} onClick={() => mergeWithRemote("remote")}>
              Keep the other version
            </button>
          </div>
        </div>
      )}
      {conflictMsg && !entryConflict && !pwChangedElsewhere && (
        <div class="vault-warn-box">
          <strong>Changed elsewhere:</strong> {conflictMsg}{" "}
          <div class="vault-row-actions">
            <button type="button" class="btn sm primary vault-touch" disabled={saving} onClick={() => mergeWithRemote()}>
              <RefreshCw size={13} /> Merge &amp; save
            </button>
            <button type="button" class="btn sm secondary vault-touch" onClick={() => lockVault(true)}>
              Discard my edits and lock
            </button>
          </div>
        </div>
      )}

      {loadingSlots ? (
        <div class="vault-empty">Loading vaults…</div>
      ) : !selectedSlot ? (
        <div class="vault-unlock-wrap">
          <div class="vault-unlock-card">
            <div class="vault-head-left">
              <KeyRound size={22} />
              <strong>No vault yet</strong>
            </div>
            <p class="vault-entry-sub wraps">
              Create a KeePass (.kdbx) vault that stays encrypted on disk or in your S3 bucket. Only your browser unlocks it.
            </p>
            <button type="button" class="btn primary" onClick={() => setShowCreate(true)}>
              <Plus size={14} /> Create your first vault
            </button>
          </div>
        </div>
      ) : !snap ? (
        <UnlockCard
          key={selectedSlot.id}
          slot={selectedSlot}
          busy={unlockBusy}
          error={unlockErr}
          onUnlockPassword={handleUnlockPassword}
          onImportKdbx={handleImportKdbx}
        />
      ) : (
        <div class={`pw-layout${draft ? " has-entry" : ""}`}>
          <Folders snap={snap} filter={groupFilter} onFilter={setGroupFilter} />

          <section class="pw-middle" aria-label={listName}>
            <FolderSelect snap={snap} filter={groupFilter} onFilter={setGroupFilter} />
            <label class="pw-search">
              <Search size={17} aria-hidden="true" />
              <input type="search" aria-label="Search" placeholder={groupFilter === "all" ? "Search all passwords" : `Search in ${listName}`} value={query} onInput={(e) => setQuery(e.currentTarget.value)} />
            </label>
            {showNewGroup && (
              <form class="pw-newfolder" onSubmit={(e) => (e.preventDefault(), addGroup())}>
                <input type="text" aria-label="Folder name" placeholder="Folder name" value={newGroupName} disabled={saving} autoFocus onInput={(e) => setNewGroupName(e.currentTarget.value)} />
                <button type="submit" class="pw-quiet" disabled={saving || !newGroupName.trim()}>Add folder</button>
                <button type="button" class="pw-quiet" onClick={() => setShowNewGroup(false)}>Cancel</button>
              </form>
            )}
            <div class="pw-listhead">
              <h2>{listName}</h2>
              <span class="pw-num">{filteredEntries.length}</span>
              {folder && <button type="button" class="pw-quiet" onClick={() => setEditingGroup(folder)}>Folder settings</button>}
            </div>
            {groupFilter === "recycle" && (binEntries.length > 0 || binTopFolders.length > 0) && (
              <div class="vault-bin-bar">
                <div class="vault-row-actions">
                  {binSelected.size > 0 && (
                    <button
                      type="button"
                      class="btn sm primary vault-touch"
                      disabled={saving}
                      onClick={() => onRestoreFromBin(Array.from(binSelected))}
                    >
                      <RotateCcw size={13} /> Restore ({binSelected.size})
                    </button>
                  )}
                  {!confirmEmptyBin ? (
                    <button
                      type="button"
                      class="btn sm secondary vault-danger-btn vault-touch"
                      disabled={saving}
                      onClick={() => setConfirmEmptyBin(true)}
                    >
                      <Trash2 size={13} /> Empty Recycle Bin
                    </button>
                  ) : (
                    <div class="vault-warn-box">
                      Permanently delete {binEntries.length} entr{binEntries.length === 1 ? "y" : "ies"}
                      {binTopFolders.length > 0 ? ` and ${binTopFolders.length} folder${binTopFolders.length === 1 ? "" : "s"}` : ""}?
                      <div class="vault-row-actions">
                        <button type="button" class="btn sm secondary vault-touch" onClick={() => setConfirmEmptyBin(false)}>
                          Cancel
                        </button>
                        <button
                          type="button"
                          class="btn sm secondary vault-danger-btn vault-touch"
                          disabled={saving}
                          onClick={onEmptyRecycleBin}
                        >
                          Confirm empty
                        </button>
                      </div>
                    </div>
                  )}
                </div>
                {binTopFolders.map((bf) => (
                  <div key={bf.id} class="vault-backup-row">
                    <span>
                      <Folder size={13} /> {bf.name} ({bf.totalEntryCount})
                    </span>
                    <button
                      type="button"
                      class="btn sm secondary vault-touch"
                      disabled={saving}
                      onClick={() => onRestoreFolderFromBin(bf.id)}
                    >
                      <RotateCcw size={13} /> Restore folder
                    </button>
                  </div>
                ))}
              </div>
            )}
            {filteredEntries.length === 0 ? (
              <div class="vault-empty">{query.trim() ? `Nothing found for "${query.trim()}".` : "Nothing in here yet."}</div>
            ) : (
              <EntryList
                entries={filteredEntries}
                folders={folderNames}
                openId={entryId}
                copied={copiedField}
                onOpen={selectEntry}
                onCopy={copySecret}
                select={groupFilter === "recycle" ? {
                  chosen: binSelected,
                  toggle: (id, on) => {
                    const next = new Set(binSelected);
                    if (on) next.add(id);
                    else next.delete(id);
                    setBinSelected(next);
                  },
                } : undefined}
              />
            )}
          </section>

          {draft && (
          <section class="pw-entry" aria-label={draft.title || "New password"}>
            <div class="pw-entryhead">
              <button type="button" class="pw-icon" aria-label="Close" title="Close" onClick={leaveEntry}><ArrowLeft class="pw-back" size={18} /><X class="pw-close" size={18} /></button>
              <h2>{editing ? (draft.id ? "Edit" : "New password") : draft.title || "No title"}</h2>
              {editing ? (
                <>
                  <button type="button" class="pw-quiet" disabled={saving} onClick={stopEditing}>Cancel</button>
                  <button type="button" class="pw-new" disabled={saving || pwChangedElsewhere} onClick={saveDraft}>{saving ? "Saving…" : "Save"}</button>
                </>
              ) : (
                <>
                  {activeEntry?.inRecycleBin ? (
                    <button type="button" class="pw-quiet" disabled={saving} onClick={() => onRestoreFromBin([draft.id!])}><RotateCcw size={15} aria-hidden="true" /> Restore</button>
                  ) : (
                    <button type="button" class="pw-quiet" onClick={() => setEditing(true)}><Pencil size={15} aria-hidden="true" /> Edit</button>
                  )}
                  <More
                    label="More for this entry"
                    lines={[
                      { label: `Older versions (${activeEntry?.history.length ?? 0})`, onPick: () => setShowHistory(true) },
                      { label: binWord, danger: true, onPick: () => deleteDraft(binWord === "Delete forever") },
                    ]}
                  />
                </>
              )}
            </div>
            {!editing && activeEntry ? (
              <EntryView
                key={activeEntry.id}
                entry={activeEntry}
                folder={folderNames.get(activeEntry.groupId) ?? ""}
                totp={totp}
                weak={activeEntry.password && strength.tone === "bad" ? "This password is easy to guess. Change it when you can." : ""}
                copied={copiedField}
                onCopy={copySecret}
                onDownload={onDownloadAttachment}
              />
            ) : (
              <fieldset class="vault-detail" disabled={saving}>
                <div class="vault-grid-2">
                  <div class="vault-field">
                    <label for="vault-e-title">Title</label>
                    <input
                      id="vault-e-title"
                      type="text"
                      value={draft.title}
                      onInput={(e) => updateDraft({ ...draft, title: (e.currentTarget as HTMLInputElement).value })}
                      placeholder="e.g. Proxmox admin"
                    />
                  </div>
                  <div class="vault-field">
                    <label for="vault-e-group">Folder</label>
                    <select
                      id="vault-e-group"
                      value={draft.groupId}
                      onChange={(e) =>
                        updateDraft({ ...draft, groupId: (e.currentTarget as HTMLSelectElement).value })
                      }
                    >
                      {snap.groups
                        .filter((g) => !g.inRecycleBin)
                        .map((g) => (
                          <option key={g.id} value={g.id}>
                            {g.id === snap.rootGroupId ? "No folder" : folderPath(g)}
                          </option>
                        ))}
                    </select>
                  </div>
                </div>

                <div class="vault-field">
                  <label for="vault-e-user">Username</label>
                  <div class="vault-secret-row">
                    <input
                      id="vault-e-user"
                      type="text"
                      autoComplete="off"
                      value={draft.username}
                      onInput={(e) =>
                        updateDraft({ ...draft, username: (e.currentTarget as HTMLInputElement).value })
                      }
                    />
                    <button
                      type="button"
                      class="btn sm secondary"
                      onClick={() => copySecret("user", draft.username, false)}
                      aria-label="Copy username"
                    >
                      {copiedField === "user" ? <Check size={14} /> : <Copy size={14} />}
                    </button>
                  </div>
                </div>

                <div class="vault-field">
                  <label for="vault-e-pw">Password</label>
                  <div class="vault-secret-row">
                    {revealPw ? (
                      <input
                        id="vault-e-pw"
                        type="text"
                        autoComplete="new-password"
                        value={draft.password}
                        onInput={(e) =>
                          updateDraft({ ...draft, password: (e.currentTarget as HTMLInputElement).value })
                        }
                      />
                    ) : (
                      <input
                        id="vault-e-pw"
                        type="password"
                        autoComplete="new-password"
                        value={draft.password}
                        onInput={(e) =>
                          updateDraft({ ...draft, password: (e.currentTarget as HTMLInputElement).value })
                        }
                      />
                    )}
                    <button
                      type="button"
                      class="btn sm secondary"
                      onClick={() => setRevealPw(!revealPw)}
                      aria-label={revealPw ? "Hide password" : "Reveal password"}
                    >
                      {revealPw ? <EyeOff size={14} /> : <Eye size={14} />}
                    </button>
                    <button
                      type="button"
                      class="btn sm secondary"
                      onClick={() => copySecret("pw", draft.password, true)}
                      aria-label="Copy password"
                    >
                      {copiedField === "pw" ? <Check size={14} /> : <Copy size={14} />}
                    </button>
                    <button type="button" class="btn sm secondary" onClick={() => setShowGen(true)} aria-label="Generate password">
                      <KeyRound size={14} />
                    </button>
                  </div>
                  <div class="vault-strength-bar">
                    <div class={`vault-strength-fill ${strength.tone} ${strengthW}`} />
                  </div>
                  <span class="vault-entry-sub">{strength.label}</span>
                </div>

                <div class="vault-field">
                  <label for="vault-e-url">Website (http/https only)</label>
                  <div class="vault-secret-row">
                    <input
                      id="vault-e-url"
                      type="text"
                      value={draft.url}
                      onInput={(e) => updateDraft({ ...draft, url: (e.currentTarget as HTMLInputElement).value })}
                      placeholder="https://"
                    />
                    {safeUrl && (
                      <a
                        class="btn sm secondary"
                        href={safeUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        aria-label="Open website"
                      >
                        <ExternalLink size={14} />
                      </a>
                    )}
                  </div>
                </div>

                <div class="vault-field">
                  <label for="vault-e-totp">One-time code secret (optional)</label>
                  <input
                    id="vault-e-totp"
                    type="password"
                    autoComplete="off"
                    value={draft.totp}
                    onInput={(e) => updateDraft({ ...draft, totp: (e.currentTarget as HTMLInputElement).value })}
                    placeholder="otpauth://totp/... or Base32 key"
                  />
                  {totp && (
                    <div class="vault-totp">
                      <span class="vault-totp-code">{totp.code}</span>
                      <div class="vault-row-actions">
                        <span class="vault-chip">{totp.remaining}s</span>
                        <button
                          type="button"
                          class="btn sm secondary"
                          onClick={() => copySecret("totp", totp.code, true)}
                        >
                          {copiedField === "totp" ? <Check size={14} /> : <Copy size={14} />}
                        </button>
                      </div>
                    </div>
                  )}
                </div>

                <div class="vault-grid-2">
                  <div class="vault-field">
                    <label for="vault-e-tags">Tags (comma-separated)</label>
                    <input
                      id="vault-e-tags"
                      type="text"
                      value={tagInput}
                      onInput={(e) => {
                        setTagInput((e.currentTarget as HTMLInputElement).value);
                        setDirty(true);
                      }}
                      placeholder="prod, ssh, router"
                    />
                  </div>
                  <div class="vault-field">
                    <label for="vault-e-exp">Expires on (optional)</label>
                    <input
                      id="vault-e-exp"
                      type="date"
                      value={draft.expiresAt ? draft.expiresAt.slice(0, 10) : ""}
                      onInput={(e) => {
                        const val = (e.currentTarget as HTMLInputElement).value;
                        updateDraft({ ...draft, expiresAt: val ? new Date(val + "T00:00:00Z").toISOString() : null });
                      }}
                    />
                  </div>
                </div>

                <div class="vault-field">
                  <label>Custom fields</label>
                  {draft.customFields.map((cf, i) => (
                    <div key={`${cf.name}-${i}`} class="vault-secret-row">
                      <span class="vault-chip">{cf.name}</span>
                      {cf.protected ? (
                        <input
                          type="password"
                          value={cf.value}
                          onInput={(e) => {
                            const next = [...draft.customFields];
                            next[i] = { ...cf, value: (e.currentTarget as HTMLInputElement).value };
                            updateDraft({ ...draft, customFields: next });
                          }}
                        />
                      ) : (
                        <input
                          type="text"
                          value={cf.value}
                          onInput={(e) => {
                            const next = [...draft.customFields];
                            next[i] = { ...cf, value: (e.currentTarget as HTMLInputElement).value };
                            updateDraft({ ...draft, customFields: next });
                          }}
                        />
                      )}
                      <button
                        type="button"
                        class="btn sm secondary"
                        onClick={() => copySecret(`cf-${i}`, cf.value, cf.protected)}
                        aria-label={`Copy ${cf.name}`}
                      >
                        {copiedField === `cf-${i}` ? <Check size={13} /> : <Copy size={13} />}
                      </button>
                      <button
                        type="button"
                        class="btn sm secondary"
                        onClick={() =>
                          updateDraft({
                            ...draft,
                            customFields: draft.customFields.filter((_, idx) => idx !== i),
                          })
                        }
                        aria-label={`Remove ${cf.name}`}
                      >
                        <X size={13} />
                      </button>
                    </div>
                  ))}
                  <div class="vault-secret-row">
                    <input
                      type="text"
                      placeholder="New field name"
                      value={newCfName}
                      onInput={(e) => {
                        setNewCfName((e.currentTarget as HTMLInputElement).value);
                        setCfErr("");
                      }}
                    />
                    <button
                      type="button"
                      class="btn sm secondary"
                      onClick={() => {
                        const name = newCfName.trim();
                        if (!name) return;
                        if (STANDARD_FIELDS.has(name)) return setCfErr(`"${name}" is already used by OpsDesk. Choose another name.`);
                        if (draft.customFields.some((c) => c.name.trim() === name)) return setCfErr(`There is already a field called "${name}".`);
                        updateDraft({
                          ...draft,
                          customFields: [...draft.customFields, { name, value: "", protected: true }],
                        });
                        setNewCfName("");
                      }}
                    >
                      <Plus size={13} /> Add field
                    </button>
                  </div>
                  {cfErr && <div class="vault-error" role="alert">{cfErr}</div>}
                </div>

                {draft.id && (
                  <div class="vault-field">
                    <label>
                      <Paperclip size={12} /> Attachments ({draft.attachments.length})
                    </label>
                    {draft.attachments.map((a) => (
                      <div key={a.name} class="vault-backup-row">
                        <span class="vault-mono">
                          {a.name} <span class="vault-entry-sub">({formatBytes(a.size)})</span>
                        </span>
                        <div class="vault-row-actions">
                          <button type="button" class="btn sm secondary" onClick={() => onDownloadAttachment(a.name)}>
                            <Download size={13} /> Download
                          </button>
                          <button
                            type="button"
                            class="btn sm secondary"
                            disabled={saving}
                            onClick={() => onRemoveAttachment(a.name)}
                            aria-label={`Remove ${a.name}`}
                          >
                            <Trash2 size={13} />
                          </button>
                        </div>
                      </div>
                    ))}
                    <input type="file" onChange={onAddAttachment} aria-label="Add attachment" />
                  </div>
                )}

                <div class="vault-field">
                  <label for="vault-e-notes">Notes</label>
                  <textarea
                    id="vault-e-notes"
                    class="vault-textarea"
                    value={draft.notes}
                    onInput={(e) => updateDraft({ ...draft, notes: (e.currentTarget as HTMLTextAreaElement).value })}
                  />
                </div>

                <div class="vault-row-actions">
                  <label>
                    <input
                      type="checkbox"
                      checked={draft.favorite}
                      onChange={(e) =>
                        updateDraft({ ...draft, favorite: (e.currentTarget as HTMLInputElement).checked })
                      }
                    />{" "}
                    Favorite
                  </label>
                </div>
              </fieldset>
            )}
          </section>
          )}
        </div>
      )}

      {showCreate && (
        <CreateVaultModal
          onClose={() => setShowCreate(false)}
          onCreated={(v) => {
            setShowCreate(false);
            loadSlots().then(() => setSelectedId(v.id));
          }}
        />
      )}

      {showGen && (
        <GeneratorModal
          onClose={() => setShowGen(false)}
          onCopied={() => setClipTimer(30)}
          onUse={draft && !saving ? (pw) => updateDraft({ ...draft, password: pw }) : undefined}
        />
      )}

      {showExport && snap && dbRef.current && selectedSlot && (
        <ExportImportModal
          vaultName={selectedSlot.name}
          db={dbRef.current}
          snap={snap}
          onClose={() => setShowExport(false)}
          onImportPayload={(fn) => mutateAndSave(fn)}
        />
      )}

      {showBackups && selectedSlot && (
        <BackupsModal
          slot={selectedSlot}
          onClose={() => setShowBackups(false)}
          onRestored={() => {
            setShowBackups(false);
            lockVault(true);
            loadSlots();
          }}
          onDeleted={() => {
            setShowBackups(false);
            lockVault(true);
            setSelectedId("");
            loadSlots();
          }}
        />
      )}

      {showHistory && activeEntry && snap && (
        <EntryHistoryModal
          key="EntryHistoryModal"
          entry={activeEntry}
          historyMaxItems={snap.historyMaxItems}
          historyMaxSize={snap.historyMaxSize}
          busy={saving}
          onRestore={onRestoreHistory}
          onClear={onClearHistory}
          onDownloadAttachment={onDownloadHistoryAttachment}
          onClose={() => setShowHistory(false)}
        />
      )}

      {showChangePw && dbRef.current && selectedSlot && (
        <ChangePasswordModal
          key="ChangePasswordModal"
          vaultId={selectedSlot.id}
          vaultName={selectedSlot.name}
          db={dbRef.current}
          oldBackupBytes={lastSavedBytesRef.current}
          mutateAndSave={(m) => mutateAndSave(m, { isEntrySave: false, once: true })}
          onSuccess={() => {
            setShowChangePw(false);
            say("Master password updated and verified", 4000);
          }}
          onClose={() => setShowChangePw(false)}
        />
      )}

      {editingGroup && snap && (
        <FolderModal
          key="FolderModal"
          group={editingGroup}
          snap={snap}
          busy={saving}
          onRename={async (name) => {
            await mutateAndSave((working) => renameGroupInDb(working, editingGroup.id, name));
          }}
          onMove={async (newParentId) => {
            await mutateAndSave((working) => moveGroupInDb(working, editingGroup.id, newParentId));
          }}
          onCreateChild={async (name) => {
            await mutateAndSave((working) => createGroupInDb(working, name, editingGroup.id));
          }}
          onDelete={async () => {
            const permanent = !snap.recycleBinEnabled || editingGroup.inRecycleBin;
            const inside = new Set([editingGroup.id]); // groups come parent first; binned ones count too
            for (const g of snap.groups) if (g.parentId && inside.has(g.parentId)) inside.add(g.id);
            const seen = new Set([...inside, ...snap.entries.filter((e) => inside.has(e.groupId)).map((e) => e.id)]);
            const res = await mutateAndSave((working) => deleteGroupInDb(working, editingGroup.id, permanent, seen));
            if (groupFilter === editingGroup.id) setGroupFilter("all");
            say(
              res.binned
                ? `Moved folder (${res.entries} entr${res.entries === 1 ? "y" : "ies"}) to Recycle Bin`
                : `Deleted folder (${res.entries} entr${res.entries === 1 ? "y" : "ies"})`,
              3000,
            );
          }}
          onClose={() => setEditingGroup(null)}
        />
      )}
      </div>
    </div>
  );
}

function CreateVaultModal({
  onClose,
  onCreated,
}: {
  onClose: () => void;
  onCreated: (slot: VaultSlot) => void;
}) {
  const [name, setName] = useState("Main Vault");
  const [source, setSource] = useState<"local" | "s3">("local");
  const [s3Conns, setS3Conns] = useState<S3ConnSummary[]>([]);
  const [s3Cid, setS3Cid] = useState("");
  const [s3Bucket, setS3Bucket] = useState("");
  const [s3Key, setS3Key] = useState("vault/main.kdbx");
  const [autoLock, setAutoLock] = useState(300);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  useEffect(() => {
    read<{ connections?: S3ConnSummary[] }>("s3.connections", {})
      .then((r) => {
        const list = r?.connections ?? [];
        setS3Conns(list);
        if (list[0]) setS3Cid(list[0].id);
      })
      .catch((e) => console.warn("[opsdesk] S3 connections not read; S3 is not offered:", failText(e)));
  }, []);

  const submit = async (e: Event) => {
    e.preventDefault();
    setErr("");
    setBusy(true);
    try {
      const slot = await createVaultSlot({
        name,
        source,
        s3_cid: source === "s3" ? s3Cid : undefined,
        s3_bucket: source === "s3" ? s3Bucket : undefined,
        s3_key: source === "s3" ? s3Key : undefined,
        auto_lock_secs: autoLock,
      });
      onCreated(slot);
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : String(ex));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div class="vault-modal-backdrop" role="dialog" aria-modal="true" aria-label="New vault">
      <form class="vault-modal" onSubmit={submit}>
        <div class="vault-modal-head">
          <h2>New vault</h2>
          <button type="button" class="btn sm secondary" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>
        <div class="vault-field">
          <label for="nv-name">Vault name</label>
          <input
            id="nv-name"
            type="text"
            value={name}
            onInput={(e) => setName((e.currentTarget as HTMLInputElement).value)}
            required
          />
        </div>
        <div class="vault-field">
          <label for="nv-source">Where to store it</label>
          <select
            id="nv-source"
            value={source}
            onChange={(e) => setSource((e.currentTarget as HTMLSelectElement).value as "local" | "s3")}
          >
            <option value="local">On this server (encrypted .kdbx + backups)</option>
            <option value="s3">In an S3 bucket (reuses Files → S3 connection)</option>
          </select>
        </div>
        {source === "s3" && (
          <>
            <div class="vault-field">
              <label for="nv-s3-cid">S3 connection</label>
              <select
                id="nv-s3-cid"
                value={s3Cid}
                onChange={(e) => setS3Cid((e.currentTarget as HTMLSelectElement).value)}
              >
                {s3Conns.length === 0 && <option value="">No S3 connections configured</option>}
                {s3Conns.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name}
                  </option>
                ))}
              </select>
            </div>
            <div class="vault-grid-2">
              <div class="vault-field">
                <label for="nv-s3-bucket">Bucket</label>
                <input
                  id="nv-s3-bucket"
                  type="text"
                  value={s3Bucket}
                  onInput={(e) => setS3Bucket((e.currentTarget as HTMLInputElement).value)}
                  placeholder="my-backups"
                  required
                />
                <span class="sub">Created for you if it does not exist yet.</span>
              </div>
              <div class="vault-field">
                <label for="nv-s3-key">File path (.kdbx)</label>
                <input
                  id="nv-s3-key"
                  type="text"
                  value={s3Key}
                  onInput={(e) => setS3Key((e.currentTarget as HTMLInputElement).value)}
                  placeholder="vault/main.kdbx"
                  required
                />
              </div>
            </div>
          </>
        )}
        <div class="vault-field">
          <label for="nv-lock">Lock automatically after idle (seconds)</label>
          <input
            id="nv-lock"
            type="number"
            min={60}
            max={3600}
            value={autoLock}
            onInput={(e) => setAutoLock(Number((e.currentTarget as HTMLInputElement).value) || 300)}
          />
        </div>
        {err && <div class="vault-error">{err}</div>}
        <div class="vault-modal-foot">
          <button type="button" class="btn secondary" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" class="btn primary" disabled={busy}>
            {busy ? "Creating…" : "Create vault"}
          </button>
        </div>
      </form>
    </div>
  );
}
