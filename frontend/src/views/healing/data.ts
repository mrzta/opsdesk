// Self-healing rules: the records, and the sentence that says what one does.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { bytes } from "../../format";
import { onStream } from "../../store";
import type { BgJob as Job } from "../../types";
import { errMessage } from "../network/common";

export type Kind = "service" | "container" | "unit" | "disk";
export type Rule = {
  id: string; kind: Kind; target: string; host_id: string; fix: "container" | "unit" | "clean"; name: string;
  minutes: number; pct: number; enabled: boolean; stopped: boolean; server: string; subject: string;
  last: { at: number; running: boolean; ok: boolean; text: string } | null;
};
export type Suggestion = Pick<Rule, "kind" | "target" | "host_id" | "fix" | "name" | "server" | "subject"> & { bytes?: number };

export function sentence(r: Suggestion & { minutes?: number; pct?: number }) {
  const mins = r.minutes ?? 2;
  const wait = `for ${mins} minute${mins === 1 ? "" : "s"}`;
  if (r.kind === "disk") return `When it is over ${r.pct ?? 90}% full, clear old Docker images${r.bytes ? ` (${bytes(r.bytes)} now)` : ""}.`;
  const what = r.kind === "service" ? `When it does not answer ${wait}` : r.kind === "container" ? `When it is stopped or unhealthy ${wait}` : `When it has failed ${wait}`;
  return `${what}, restart ${r.kind === "service" ? `${r.name} on ${r.server}` : "it"}.`;
}

/** The rules, read again when one of their jobs starts or ends. */
export function useRules() {
  const [rules, setRules] = useState<Rule[] | null>(null);
  const [error, setError] = useState("");
  const [jobs, setJobs] = useState<Record<string, Job>>({});
  const load = () => read<{ rules: Rule[] }>("healing.list").then((r) => (setRules(r.rules), setError("")), (e) => setError(errMessage(e)));
  useEffect(() => {
    void load();
    const every = setInterval(() => document.hidden || void load(), 30000); // the rules work in another process
    const seen: Record<string, string> = {};
    const off = onStream("job", (d) => {
      const j = d as Job;
      if (!j.kind.startsWith("heal:")) return;
      setJobs((now) => ({ ...now, [j.kind.slice(5)]: j }));
      if (seen[j.kind] !== j.state) void load();
      seen[j.kind] = j.state;
    });
    return () => {
      clearInterval(every);
      off();
    };
  }, []);
  return { rules, error, jobs, load };
}
