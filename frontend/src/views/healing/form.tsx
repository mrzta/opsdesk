// The window that makes or changes a rule: what to watch, then what to do. The choices are read live.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { bytes } from "../../format";
import { ask } from "../../modal";
import { Bar } from "../../progress";
import { useServices } from "../../store";
import { errMessage, op } from "../network/common";
import type { Kind, Rule, Suggestion } from "./data";

type Choices = { docker: boolean; containers: { name: string; word: string; open: string }[]; units: string[]; disk: { mount?: string; pct?: number; bytes?: number } };
type Start = Partial<Rule> | Suggestion;
const KINDS: [Kind, string][] = [
  ["service", "An address or website stops answering"],
  ["container", "A container stops or is unhealthy"],
  ["disk", "A server's disk gets full"],
  ["unit", "A system service fails"],
];

export function RuleForm({ start, close }: { start: Start; close: (ok?: boolean) => void }) {
  const { services } = useServices();
  const [servers, setServers] = useState<{ host_id: string; name: string }[]>([]);
  const [f, setF] = useState({ kind: "service" as Kind, target: "", host_id: "", fix: "container", name: "", minutes: 2, pct: 90, ...start });
  const [got, setGot] = useState<Choices | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const set = (more: Partial<typeof f>) => setF((now) => ({ ...now, ...more }));
  useEffect(() => {
    read<{ servers: typeof servers }>("docker.servers").then((r) => setServers(r.servers), (e) => setError(errMessage(e)));
  }, []);
  useEffect(() => {
    if (!f.host_id) return;
    setGot(null);
    setError("");
    read<Choices>("healing.choices", { host_id: f.host_id }).then((c) => {
      setGot(c);
      // The container that answers on this check's port is the one to restart.
      const check = services.find((s) => s.id === f.target);
      const guess = check && c.containers.find((x) => check.port && x.open.split(",").includes(String(check.port)));
      if (f.kind === "service" && !f.name && guess) set({ fix: "container", name: guess.name });
    }, (e) => setError(errMessage(e)));
  }, [f.host_id]);
  const pick = f.name ? `${f.fix}:${f.name}` : "";
  const units = got && (f.kind === "service" || f.kind === "unit") ? got.units : [];
  const boxes = got && (f.kind === "service" || f.kind === "container") ? got.containers : [];
  const ready = f.host_id && (f.kind === "disk" ? got?.docker : f.name) && (f.kind !== "service" || f.target);
  return (
    <form
      class="net-form"
      onSubmit={(e) => {
        e.preventDefault();
        setBusy(true);
        const { kind, target, host_id, fix, name, minutes, pct } = f;
        op("healing.save", { id: "id" in f ? f.id : "", kind, host_id, name, minutes, pct, fix: kind === "disk" ? "clean" : fix, target: kind === "disk" ? got?.disk.mount || target : target })
          .then(() => close(true), (x) => (setError(errMessage(x)), setBusy(false)));
      }}
    >
      <label class="field"><span>When</span>
        <select value={f.kind} onChange={(e) => set({ kind: e.currentTarget.value as Kind, name: "", fix: e.currentTarget.value === "unit" ? "unit" : "container" })}>
          {KINDS.map(([k, label]) => <option key={k} value={k}>{label}</option>)}
        </select>
      </label>
      {f.kind === "service" && (
        <label class="field"><span>Which one</span>
          <select value={f.target} onChange={(e) => set({ target: e.currentTarget.value, name: "" })}>
            <option value="">Choose</option>
            {services.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
        </label>
      )}
      <label class="field"><span>{f.kind === "service" ? "It runs on" : "Server"}</span>
        <select value={f.host_id} onChange={(e) => set({ host_id: e.currentTarget.value, name: "" })}>
          <option value="">Choose</option>
          {servers.map((s) => <option key={s.host_id} value={s.host_id}>{s.name}</option>)}
        </select>
      </label>
      {f.host_id && !got && !error && <Bar share={null} label="Looking at what runs there" />}
      {got && f.kind !== "disk" && (
        <label class="field"><span>Restart</span>
          <select value={pick} onChange={(e) => { const [fix, ...rest] = e.currentTarget.value.split(":"); set({ fix: fix as typeof f.fix, name: rest.join(":") }); }}>
            <option value="">Choose</option>
            {boxes.length > 0 && <optgroup label="Containers">{boxes.map((c) => <option key={c.name} value={`container:${c.name}`}>{c.name}{c.word !== "running" ? ` (${c.word})` : ""}</option>)}</optgroup>}
            {units.length > 0 && <optgroup label="System services">{units.map((u) => <option key={u} value={`unit:${u}`}>{u}</option>)}</optgroup>}
          </select>
        </label>
      )}
      {got && f.kind === "disk" && (got.docker
        ? <p>Clears images that no container uses. The ones you built there yourself are kept. {got.disk.bytes ? `${bytes(got.disk.bytes)} could go now.` : "There is nothing to clear now."}</p>
        : <p class="bad-text">There is no Docker on this server.</p>)}
      {got && !got.docker && f.kind === "container" && <p class="bad-text">There is no Docker on this server.</p>}
      {f.kind === "disk" ? (
        <label class="field"><span>When it is over</span>
          <select value={String(f.pct)} onChange={(e) => set({ pct: Number(e.currentTarget.value) })}>{[80, 85, 90, 95].map((n) => <option key={n} value={String(n)}>{n}% full</option>)}</select>
        </label>
      ) : (
        <label class="field"><span>Wait first</span>
          <select value={String(f.minutes)} onChange={(e) => set({ minutes: Number(e.currentTarget.value) })}>{[1, 2, 5, 10, 30].map((n) => <option key={n} value={String(n)}>{n} minute{n === 1 ? "" : "s"}</option>)}</select>
        </label>
      )}
      {error && <p class="error" role="alert">{error}</p>}
      <div class="btn-row">
        <button type="submit" class="btn" disabled={!ready || busy}>Save rule</button>
        <button type="button" class="btn secondary" onClick={() => close()}>Cancel</button>
      </div>
    </form>
  );
}

export const askRule = (start: Start = {}, title = "New rule") => ask<boolean>(title, (close) => <RuleForm start={start} close={close} />);
