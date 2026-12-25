import { SquareTerminal } from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import { read } from "../../src/api";
import type { Device } from "../../src/types";
import { errMessage } from "../../src/views/network/common";
import { openPage } from "../nav";
import { PaneHead } from "./head";
import { Screen } from "./screen";
import { holdBusy } from "../busy";

/** As the website's terminal page: a managed machine, never OpsDesk's own container. */
export function canTerminal(device: Device): boolean {
  return device.managed && !!device.host_id && device.host_id !== "local";
}

type Targets = { locked: string; hosts: { host_id: string; problem: string }[] };

export function TerminalPane({ device, onClose }: { device: Device; onClose: () => void }) {
  // Keyed by machine: changing it closes the old session and starts clean.
  return <Shell key={device.host_id} device={device} onClose={onClose} />;
}

function Shell({ device, onClose }: { device: Device; onClose: () => void }) {
  const [targets, setTargets] = useState<Targets | null>(null);
  const [error, setError] = useState("");
  const [turn, setTurn] = useState(0); // "Open again" starts a new screen
  const [state, setState] = useState("connecting");

  useEffect(() => {
    holdBusy("terminal", true);
    return () => holdBusy("terminal", false);
  }, []);

  useEffect(() => {
    let live = true;
    setTargets(null);
    setError("");
    read<Targets>("terminal.targets").then(
      (t) => live && setTargets(t),
      (e) => live && setError(errMessage(e)),
    );
    return () => void (live = false);
  }, [turn]);

  const host = targets?.hosts.find((h) => h.host_id === device.host_id);
  const problem = error || targets?.locked || host?.problem || (targets && !host ? "A terminal can't be opened on this machine." : "");
  const run = !!targets && !problem;

  return (
    <section class="pp" aria-label={`Terminal on ${device.name}`}>
      <PaneHead icon={<SquareTerminal size={16} aria-hidden="true" />} name="Terminal" where={run ? state : device.name} onClose={onClose} />
      {run ? (
        <Screen key={turn} hostId={device.host_id} name={device.name} onState={setState} onAgain={() => setTurn(turn + 1)} />
      ) : (
        <div class="pp-say">
          {problem ? (
            <>
              <p class="bad" role="alert">{problem}</p>
              {targets?.locked && <button type="button" onClick={() => openPage("/settings/security")}>Open Security</button>}
              <button type="button" onClick={() => setTurn(turn + 1)}>Try again</button>
            </>
          ) : (
            <p role="status">Loading…</p>
          )}
        </div>
      )}
    </section>
  );
}
