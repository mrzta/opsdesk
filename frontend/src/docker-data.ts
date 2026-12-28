// What the servers run: stacks from their last snapshot, containers asked from each server. Kept while
// the window is open, so going back to the page shows it at once.
import { useCallback, useEffect, useState } from "preact/hooks";
import type { Answer, Box, Fleet, Server } from "../desktop/screens/apps/types";
import { up } from "../desktop/screens/apps/types";
import { call, read } from "./api";
import { failText } from "./crash";
import { dockerRows, type StackRow } from "./stack-model";
import { useDevices, useServices } from "./store";

/** Restart a whole stack. */
export async function restartStack(
  row: StackRow,
  onContainer?: (box: Box) => void,
): Promise<{ ok: boolean; text: string }> {
  // One container at a time, never "stop all, then start": a refused start would leave the stack down.
  const all = row.containers ?? [];
  const own = all.filter((c) => c.own);
  if (own.length) return { ok: false, text: `Not restarted: ${own.map((c) => c.name).join(", ")} is OpsDesk itself.` };
  const running = all.filter((c) => up(c) || c.tone === "bad"); // a setup container that has finished stays finished
  const boxes = running.length ? running : all;
  for (const c of boxes) {
    try {
      const r = await call<{ container: Box }>("docker.act", { host_id: row.hostId, name: c.name, act: "restart" });
      onContainer?.(r.container);
      if (!up(r.container)) {
        return { ok: false, text: `${c.name} did not come back up (${r.container.word}).` };
      }
    } catch (e) {
      return { ok: false, text: `${c.name}: ${failText(e)}` };
    }
  }
  return { ok: true, text: "Restarted" };
}

const FRESH_MS = 120_000; // read again this often while the window is in view
let kept: { fleet: Fleet | null; servers: Server[] | null; answers: Record<string, Answer> } = { fleet: null, servers: null, answers: {} };

export function useDocker(stats = false) {
  const { services, loaded: servicesLoaded, error: servicesError } = useServices();
  const { devices } = useDevices();
  const [fleet, setFleet] = useState<Fleet | null>(kept.fleet);
  const [servers, setServers] = useState<Server[] | null>(kept.servers);
  const [answers, setAnswers] = useState<Record<string, Answer>>(kept.answers);
  const [fleetError, setFleetError] = useState("");
  const [serversError, setServersError] = useState("");
  kept = { fleet, servers, answers };

  const loadFleet = useCallback(async () => {
    try {
      setFleet(await read<Fleet>("patching.stacks_fleet"));
      setFleetError("");
    } catch (e) {
      setFleetError(failText(e));
    }
  }, []);

  const askServer = useCallback(async (hostId: string) => {
    const put = (a: Answer) => setAnswers((all) => ({ ...all, [hostId]: a }));
    const had = !!kept.answers[hostId];
    try {
      if (!had) put(await read<Answer>("docker.containers", { host_id: hostId }));
      if (stats || had) put(await read<Answer>("docker.containers", { host_id: hostId, stats }));
    } catch (e) {
      setAnswers((all) => ({ ...all, [hostId]: { docker: true, containers: all[hostId]?.containers ?? [], error: failText(e) } }));
    }
  }, [stats]);

  const reload = useCallback(async () => {
    setServersError("");
    void loadFleet();
    try {
      const r = await read<{ servers: Server[] }>("docker.servers");
      setServers(r.servers);
      r.servers.forEach((s) => void askServer(s.host_id));
    } catch (e) {
      setServersError(failText(e));
      setServers((old) => old ?? []);
    }
  }, [askServer, loadFleet]);

  useEffect(() => {
    let last = Date.now();
    const load = () => ((last = Date.now()), void reload());
    const look = () => void (!document.hidden && Date.now() - last > FRESH_MS && load());
    load();
    const timer = window.setInterval(look, 15_000);
    document.addEventListener("visibilitychange", look);
    return () => (clearInterval(timer), document.removeEventListener("visibilitychange", look));
  }, [reload]);

  const updateContainer = useCallback((hostId: string, updated: Box) => {
    setAnswers((all) => (all[hostId] ? { ...all, [hostId]: { ...all[hostId], containers: all[hostId].containers.map((x) => (x.name === updated.name ? updated : x)) } } : all));
  }, []);

  const answered = !!servers && servers.every((s) => !!answers[s.host_id]);
  const rows = dockerRows(services, devices, fleet, servers, answers);
  // Until every server has answered, a check may still turn out to be a stack's.
  if (!answered) rows.other = [];
  const errors = [...new Set([servicesError, fleetError, serversError, ...(servers ?? []).flatMap((s) => (answers[s.host_id]?.error ? [`${s.name}: ${answers[s.host_id].error}`] : []))])].filter(Boolean) as string[];
  const loading = (!servicesLoaded && !servicesError) || (!fleet && !fleetError) || (!servers && !serversError);
  return { ...rows, services, servicesLoaded, servicesError, devices, fleet, servers, answers, errors, loading, answered, reload, loadFleet, askServer, updateContainer };
}
