// "Where they go" tab: backup places (free space, used, plans) and the recovery key section.
import { KeyRound, Plus } from "lucide-preact";
import { useState } from "preact/hooks";
import { call } from "../../api";
import { ago } from "../../format";
import { backupErr, fmtSize, loadBackups, pct } from "./data";
import { openAddPlace } from "./place-modal";
import { openRecoveryKey } from "./recovery-key";
import type { BackupKeyInfo, MessageResult, Place } from "./types";

export function PlacesTab({ places, keyInfo }: { places: Place[]; keyInfo: BackupKeyInfo }) {
  const [busyId, setBusyId] = useState("");
  const [err, setErr] = useState("");
  const [note, setNote] = useState("");
  const [keyBusy, setKeyBusy] = useState(false);

  async function remove(place: Place) {
    setBusyId(place.id);
    setErr("");
    setNote("");
    try {
      const r = await call<MessageResult>("backup_plans.place_remove", { place_id: place.id });
      setNote(r.message || "Place removed.");
      await loadBackups();
    } catch (e) {
      setErr(backupErr(e));
    } finally {
      setBusyId("");
    }
  }

  async function showKey() {
    setKeyBusy(true);
    setErr("");
    try {
      await openRecoveryKey(keyInfo.saved);
    } catch (e) {
      setErr(backupErr(e));
    } finally {
      setKeyBusy(false);
    }
  }

  return (
    <div class="bk-places">
      <section class="bk-sec" aria-label="Places">
        <div class="bk-sec-h">
          <h3>Places</h3>
          <button type="button" class="bt" onClick={() => void openAddPlace()}>
            <Plus size={15} aria-hidden="true" />
            <span>Add place</span>
          </button>
        </div>

        {err && <p class="bk-err" role="alert">{err}</p>}
        {note && <p class="bk-note" role="status">{note}</p>}

        {places.length === 0 ? (
          <p class="bk-muted">No places added yet. Add a folder on another disk to store copies.</p>
        ) : (
          <ul class="bk-place-list">
            {places.map((pl) => {
              const total = Math.max(pl.size, 1);
              const usedOnDisk = Math.max(0, pl.size - pl.free);
              const filled = pl.size > 0 ? pct(usedOnDisk, total) : 0;
              const fillClass = filled >= 90 ? "bad" : filled >= 75 ? "warn" : "ok";
              return (
                <li key={pl.id}>
                  <div class="bk-place-row">
                    <div class="bk-place-info">
                      <strong>{pl.host_name}</strong>
                      <span class="bk-place-path">{pl.path}</span>
                      <div class="bk-place-meta">
                        <span>{fmtSize(pl.free)} free of {fmtSize(pl.size)}</span>
                        <span>{fmtSize(pl.used)} used by OpsDesk</span>
                        <span>{pl.plans === 1 ? "1 backup" : `${pl.plans} backups`}</span>
                        {pl.seen > 0 && <span>Checked {ago(pl.seen)}</span>}
                      </div>
                      {pl.size > 0 && (
                        <span class="bk-bar bk-place-bar">
                          <svg viewBox="0 0 100 4" preserveAspectRatio="none" aria-hidden="true">
                            <rect class={`bk-bar-fill ${fillClass}`} x="0" y="0" width={filled} height="4" />
                          </svg>
                        </span>
                      )}
                      {pl.error && <p class="bk-err">{pl.error}</p>}
                    </div>
                    <button
                      type="button"
                      class="bt"
                      disabled={busyId === pl.id || pl.plans > 0}
                      title={pl.plans > 0 ? "Move or remove the backups that use this place first." : undefined}
                      onClick={() => void remove(pl)}
                    >
                      {busyId === pl.id ? "Removing…" : "Remove"}
                    </button>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      <section class="bk-keysec" aria-label="Recovery key">
        <h3>Recovery key</h3>
        <p>
          All your backups share one recovery key. Without it nobody can open your backups, not even OpsDesk on a new server.
        </p>
        <p>
          {keyInfo.saved
            ? "You marked it as saved outside OpsDesk."
            : "Not marked as saved yet. No backup runs until you confirm you have kept it outside OpsDesk."}
        </p>
        <div class="bk-inline">
          <button type="button" class="bt" disabled={keyBusy} onClick={() => void showKey()}>
            <KeyRound size={15} aria-hidden="true" />
            <span>{keyBusy ? "Checking…" : "Show it again"}</span>
          </button>
        </div>
      </section>
    </div>
  );
}
