// First-visit empty screen and the 3-step setup flow (where -> what -> recovery key).
import { useState } from "preact/hooks";
import { call } from "../../api";
import { confirmed } from "../../confirm-you";
import { backupErr, loadBackups } from "./data";
import { PlaceForm } from "./place-modal";
import { PlanForm } from "./plan-modal";
import { RecoveryKeyPanel } from "./recovery-key";
import type { BackupView, Place } from "./types";

export function SetupFlow({
  data,
  initialStep = 0,
  onDone,
}: {
  data: BackupView;
  initialStep?: 0 | 1 | 2 | 3;
  onDone: (planId?: string) => void;
}) {
  const [step, setStep] = useState<0 | 1 | 2 | 3>(initialStep);
  const [places, setPlaces] = useState<Place[]>(data.places);
  const [placeId, setPlaceId] = useState(data.places[0]?.id || "");
  const [planId, setPlanId] = useState("");
  const [key, setKey] = useState("");
  const [keyErr, setKeyErr] = useState("");

  async function goToKey() {
    setStep(3);
    setKeyErr("");
    try {
      const r = await confirmed(() => call<{ key: string }>("backup_plans.key", {}));
      setKey(r.key);
    } catch (e) {
      setKeyErr(backupErr(e));
    }
  }

  if (step === 0) {
    return (
      <div class="bk-empty">
        <h2>Keep encrypted copies on another disk</h2>
        <p>
          Back up your Docker stacks, server folders and OpsDesk itself every night. You can put back everything, or just one file.
        </p>
        <button type="button" class="btn" onClick={() => setStep(data.places.length > 0 ? 2 : 1)}>
          Set up the first backup
        </button>
      </div>
    );
  }

  return (
    <div class="bk-setup">
      <ol class="bk-steps" aria-label="Setup steps">
        <li class={step > 1 ? "done" : ""} aria-current={step === 1 ? "step" : undefined}>
          <span class="bk-step-num">1</span>
          <span>Where copies go</span>
        </li>
        <li class={step > 2 ? "done" : ""} aria-current={step === 2 ? "step" : undefined}>
          <span class="bk-step-num">2</span>
          <span>What to back up</span>
        </li>
        <li aria-current={step === 3 ? "step" : undefined}>
          <span class="bk-step-num">3</span>
          <span>Recovery key</span>
        </li>
      </ol>

      {step === 1 && (
        <PlaceForm
          submitLabel="Next"
          onSaved={async (newId) => {
            const fresh = await loadBackups();
            if (fresh) setPlaces(fresh.places);
            setPlaceId(newId);
            setStep(2);
          }}
          onCancel={() => setStep(0)}
        />
      )}

      {step === 2 && (
        <PlanForm
          places={places}
          prefill={{ place_id: placeId }}
          submitLabel="Save and go on"
          onPlacesChanged={setPlaces}
          onSaved={(newPlanId) => {
            setPlanId(newPlanId);
            void goToKey();
          }}
          onCancel={() => setStep(data.places.length > 0 ? 0 : 1)}
        />
      )}

      {step === 3 && (
        <div class="bk-form">
          {keyErr && <p class="bk-err" role="alert">{keyErr}</p>}
          <RecoveryKeyPanel
            saved={data.key.saved}
            initialKey={key}
            onConfirmed={() => onDone(planId || undefined)}
          />
        </div>
      )}
    </div>
  );
}
