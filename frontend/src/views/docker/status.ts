// The one line at the top of Docker, the same on Stacks, Containers and Registries.
import type { Answer, Server } from "../../../desktop/screens/apps/types";
import { stacksHeadline, type StackRow } from "../../stack-model";

export type DockerStatus = { text: string; tone?: "warn" | "bad" };

const UP = new Set(["running", "starting", "unhealthy", "restarting"]);

export function dockerStatus(d: {
  loading: boolean;
  answered: boolean;
  servers: Server[] | null;
  answers: Record<string, Answer>;
  stacks: StackRow[];
}): DockerStatus | undefined {
  if (d.loading || !d.servers || !d.answered) return undefined;
  const boxes = Object.values(d.answers).flatMap((a) => a.containers);
  const bad = boxes.filter((c) => c.tone === "bad");
  if (bad.length) return { text: `${bad.length} container${bad.length === 1 ? " needs" : "s need"} attention`, tone: "bad" };
  if (d.stacks.length) {
    const text = stacksHeadline(d.stacks);
    const down = d.stacks.some((r) => r.note || r.state.tone === "bad");
    return down ? { text, tone: "bad" } : { text };
  }
  if (boxes.length) {
    const running = boxes.filter((c) => UP.has(c.word)).length;
    return { text: `${running} ${running === 1 ? "container runs" : "containers run"}` };
  }
  return { text: "No stacks or containers yet" };
}
