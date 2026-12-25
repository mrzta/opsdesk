// Start and stop, shared by a stack's page and its row menu, with what they answered kept per stack.
import { useState } from "preact/hooks";
import { call, read } from "../../../src/api";
import { ask } from "../../../src/modal";
import { errText } from "../../pieces";
import { readFromVault, type VaultRef } from "../../../src/views/vault/pick";
import { AcceptRisks } from "./risks";
import { errCode, errList, type Up } from "./types";

type UpAt = { name: string; up: Up; kind: "start" | "change" };
type RefusalAt = { name: string; risks: string[]; problems: string[] };
type TextAt = { name: string; text: string };

export type StackActions = ReturnType<typeof useStackActions>;

export function useStackActions(hostId: string, onChanged: () => void) {
  const [busy, setBusy] = useState<{ name: string; act: "start" | "stop" | "restart" | "update" } | null>(null);
  const [up, setUp] = useState<UpAt | null>(null);
  const [refusal, setRefusal] = useState<RefusalAt | null>(null);
  const [error, setError] = useState<TextAt | null>(null);
  const [note, setNote] = useState<TextAt | null>(null);
  const [twoFactor, setTwoFactor] = useState("");

  function clear() {
    setUp(null);
    setRefusal(null);
    setError(null);
    setNote(null);
    setTwoFactor("");
  }

  function refused(e: unknown, name: string) {
    const code = errCode(e);
    if (code === "risks_not_accepted" || code === "port_in_use") {
      setRefusal({ name, risks: errList(e, "risks"), problems: errList(e, "problems") });
    } else if (code === "two_factor_required") {
      setTwoFactor(errText(e));
    } else {
      setError({ name, text: errText(e) });
    }
  }

  async function start(name: string, accepted: string[] = []) {
    setBusy({ name, act: "start" });
    clear();
    try {
      const r = await call<Up>("docker.stack_start", { host_id: hostId, name, accepted_risks: accepted });
      setUp({ name, up: r, kind: "start" });
      onChanged();
    } catch (e) {
      refused(e, name);
    } finally {
      setBusy(null);
    }
  }

  async function stop(name: string) {
    const ok = await ask<boolean>(`Stop ${name}?`, (close) => (
      <>
        <p class="dk-muted">Its containers stop. They stay stopped until you start them again.</p>
        <div class="dk-actions">
          <button type="button" class="dk-btn" onClick={() => close()}>
            Cancel
          </button>
          <button type="button" class="dk-btn danger" onClick={() => close(true)}>
            Stop
          </button>
        </div>
      </>
    ));
    if (!ok) return;
    setBusy({ name, act: "stop" });
    clear();
    try {
      await call("docker.stack_stop", { host_id: hostId, name });
      setNote({ name, text: `${name} stopped.` });
      onChanged();
    } catch (e) {
      refused(e, name);
    } finally {
      setBusy(null);
    }
  }

  async function restart(name: string) {
    const ok = await ask<boolean>(`Restart ${name}?`, (close) => (
      <>
        <p class="dk-muted">Its containers stop and start again, one after the other. OpsDesk itself is not restarted this way.</p>
        <div class="dk-actions">
          <button type="button" class="dk-btn" onClick={() => close()}>Cancel</button>
          <button type="button" class="dk-btn danger" onClick={() => close(true)}>Restart</button>
        </div>
      </>
    ));
    if (!ok) return;
    setBusy({ name, act: "restart" });
    clear();
    try {
      const detail = await read<{
        containers: { name: string; state: string; status: string; own?: boolean }[];
      }>("docker.stack", { host_id: hostId, name });
      const own = detail.containers.find((container) => container.own);
      if (own) {
        setError({ name, text: `Not restarted: ${own.name} is OpsDesk itself.` });
        return;
      }
      const containers = detail.containers.filter((container) =>
        !container.own &&
        (container.state === "running" ||
          container.state === "restarting" ||
          container.state === "unhealthy" ||
          container.state === "crashed" ||
          (container.state === "exited" && /Exited \([1-9][0-9]*\)/.test(container.status))),
      );
      if (!containers.length) {
        setNote({ name, text: "There are no containers to restart." });
        return;
      }
      for (const container of containers) {
        try {
          const r = await call<{ container: { name: string; word: string } }>(
            "docker.act",
            { host_id: hostId, name: container.name, act: "restart" },
          );
          if (r.container.word !== "running" && r.container.word !== "starting" && r.container.word !== "unhealthy" && r.container.word !== "restarting") {
            setError({ name, text: `${container.name} did not come back up (${r.container.word}).` });
            return;
          }
        } catch (e) {
          setError({ name, text: `${container.name}: ${errText(e)}` });
          return;
        }
      }
      setNote({ name, text: `${name} restarted.` });
      onChanged();
    } catch (e) {
      refused(e, name);
    } finally {
      setBusy(null);
    }
  }

  /** Fresh values of every linked setting, sent through the usual change, which puts the old ones back
   * if the stack does not start. The values live only in this call. */
  async function update(name: string, server: string, refs: Record<string, VaultRef>) {
    clear();
    const values = await readFromVault(server, refs);
    if (!values) return;
    setBusy({ name, act: "update" });
    let accepted: string[] = [];
    try {
      for (;;) {
        try {
          const input = { host_id: hostId, name, env_set: values, vault_refs: refs, accepted_risks: accepted };
          setUp({ name, up: await call<Up>("docker.stack_change", input), kind: "change" });
          onChanged();
          return;
        } catch (e) {
          if (errCode(e) !== "risks_not_accepted") throw e;
          const ticked = await ask<string[]>(`Update ${name}?`, (close) => (
            <AcceptRisks risks={errList(e, "risks")} problems={errList(e, "problems")} busy={false} goLabel="Update" onGo={close} />
          ));
          if (!ticked) {
            setNote({ name, text: "Nothing was changed." });
            return;
          }
          accepted = ticked;
        }
      }
    } catch (e) {
      if (errCode(e) === "two_factor_required") setTwoFactor(errText(e));
      else setError({ name, text: errText(e) });
    } finally {
      setBusy(null);
    }
  }

  return { busy, up, refusal, error, note, twoFactor, start, stop, restart, update, clear };
}
