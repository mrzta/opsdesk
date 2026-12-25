// What warns before something runs, the same in the form and on a stack's page: problems, each risk
// with its own box, two-factor, and what an action answered.
import { useState } from "preact/hooks";
import { openPage } from "../../nav";
import type { Up } from "./types";

export function ProblemBlock({ title, problems }: { title: string; problems: string[] }) {
  return (
    <div class="sk-block" role="alert">
      <b>{title}</b>
      <ul>
        {problems.map((p) => (
          <li key={p}>{p}</li>
        ))}
      </ul>
    </div>
  );
}

/** Every risk in plain sight, each with its own box; the caller decides what the ticks allow. */
export function RiskList({ risks, ticked, onTick }: { risks: string[]; ticked: string[]; onTick: (next: string[]) => void }) {
  if (!risks.length) return <p class="dk-muted">Nothing in it can take control of the server.</p>;
  return (
    <div class="sk-risklist">
      <p class="sk-hint">This file can do things on the server itself. Tick each one to go on.</p>
      {risks.map((risk) => (
        <label class="sk-risk" key={risk}>
          <input
            type="checkbox"
            checked={ticked.includes(risk)}
            onChange={() => onTick(ticked.includes(risk) ? ticked.filter((x) => x !== risk) : [...ticked, risk])}
          />
          <span>{risk}</span>
        </label>
      ))}
    </div>
  );
}

/** A refusal that carries risks (or taken ports): tick them to try again. */
export function AcceptRisks({
  risks,
  problems,
  busy,
  goLabel,
  onGo,
}: {
  risks: string[];
  problems: string[];
  busy: boolean;
  goLabel: string;
  onGo: (accepted: string[]) => void;
}) {
  const [ticked, setTicked] = useState<string[]>([]);
  const all = risks.every((r) => ticked.includes(r));
  return (
    <div class="sk-accept">
      {problems.length > 0 && <ProblemBlock title="It cannot start: a port it wants is taken." problems={problems} />}
      <RiskList risks={risks} ticked={ticked} onTick={setTicked} />
      <div class="dk-actions">
        <button type="button" class="dk-btn primary" disabled={busy || problems.length > 0 || !all} onClick={() => onGo(risks)}>
          {goLabel}
        </button>
      </div>
    </div>
  );
}

export function TwoFactor({ message }: { message: string }) {
  return (
    <p class="sk-2fa" role="alert">
      {message}{" "}
      <button type="button" class="dk-link" onClick={() => openPage("/settings/security")}>
        Open security settings
      </button>
    </p>
  );
}

/** The answer to start, create or change: it ran, or why not and what Docker said. */
export function UpNote({ up, kind }: { up: Up; kind: "start" | "change" | "create" }) {
  const note = up.vault_note && (
    <p class="dk-err" role="alert">
      {up.vault_note}
    </p>
  );
  if (up.started) {
    return (
      <>
        <p class="dk-ok" role="status">
          {kind === "start" ? "Started." : kind === "change" ? "Saved and started." : "Made and started."}
        </p>
        {note}
      </>
    );
  }
  if (up.reason) {
    return (
      <div class="sk-result">
        <p class="dk-err" role="alert">
          It did not start: {up.reason}
        </p>
        {up.output.trim() && up.output.trim() !== up.reason.trim() && <pre class="sk-output">{up.output}</pre>}
        {up.restored && <p class="sk-hint">The old file and settings were put back, so what ran before runs again.</p>}
        {note}
      </div>
    );
  }
  return (
    <>
      <p class="dk-muted" role="status">
        {kind === "start" ? "It is not running." : "Saved. It was not running, so nothing was started."}
      </p>
      {note}
    </>
  );
}
