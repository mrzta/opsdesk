import { useEffect, useState } from "preact/hooks";
import { read } from "../../../api";
import { failText } from "../../../crash";
import type { Choices, Schema } from "./types";

/** What the server answers; the forms use one name for the same thing everywhere. */
type RawChoices = Omit<Choices, "storages" | "cpu_models"> & {
  storages: { storage: string; content: string[]; avail: number; total: number }[];
  cpus: string[];
};
const tidy = (r: RawChoices): Choices => ({
  ...r,
  storages: r.storages.map((s) => ({ ...s, name: s.storage, free: s.avail, total: s.total })),
  cpu_models: r.cpus,
});

const schemaCache = new Map<string, Schema>();
const schemaLoads = new Map<string, Promise<Schema>>();
const choiceCache = new Map<string, Choices>();
const choiceLoads = new Map<string, Promise<Choices>>();

function schemaKey(hostId: string, kind: "lxc" | "qemu"): string {
  return `${hostId}:${kind}`;
}

function choiceKey(hostId: string, node: string): string {
  return `${hostId}:${node}`;
}

async function fetchSchema(hostId: string, kind: "lxc" | "qemu", force = false): Promise<Schema> {
  const key = schemaKey(hostId, kind);
  const cached = schemaCache.get(key);
  if (!force && cached) return cached;
  let load = force ? undefined : schemaLoads.get(key);
  if (!load) {
    load = read<Schema>("proxmox.schema", { host_id: hostId, kind }).then((schema) => {
      schemaCache.set(key, schema);
      return schema;
    }).finally(() => {
      if (schemaLoads.get(key) === load) schemaLoads.delete(key);
    });
    schemaLoads.set(key, load);
  }
  return load;
}

async function fetchChoices(hostId: string, node: string, force = false): Promise<Choices> {
  const key = choiceKey(hostId, node);
  const cached = choiceCache.get(key);
  if (!force && cached) return cached;
  let load = force ? undefined : choiceLoads.get(key);
  if (!load) {
    load = read<RawChoices>("proxmox.choices", { host_id: hostId, node }).then((raw) => {
      const choices = tidy(raw);
      choiceCache.set(key, choices);
      return choices;
    }).finally(() => {
      if (choiceLoads.get(key) === load) choiceLoads.delete(key);
    });
    choiceLoads.set(key, load);
  }
  return load;
}

export function useSchema(hostId: string, kind: "lxc" | "qemu"): {
  schema: Schema | null;
  error: string;
  reload(): void;
} {
  const key = schemaKey(hostId, kind);
  const [schema, setSchema] = useState<Schema | null>(() => hostId ? schemaCache.get(key) ?? null : null);
  const [error, setError] = useState("");

  function reload() {
    if (!hostId) return;
    setError("");
    void fetchSchema(hostId, kind, true).then(
      (next) => setSchema(next),
      (e) => setError(failText(e)),
    );
  }

  useEffect(() => {
    let stop = false;
    if (!hostId) {
      setSchema(null);
      setError("");
      return;
    }
    const cached = schemaCache.get(key);
    setSchema(cached ?? null);
    setError("");
    if (cached) return;
    void fetchSchema(hostId, kind).then(
      (next) => !stop && setSchema(next),
      (e) => !stop && setError(failText(e)),
    );
    return () => {
      stop = true;
    };
  }, [hostId, kind, key]);

  return { schema, error, reload };
}

export function useChoices(hostId: string, node: string): {
  choices: Choices | null;
  error: string;
  reload(): void;
} {
  const key = choiceKey(hostId, node);
  const [choices, setChoices] = useState<Choices | null>(() => hostId && node ? choiceCache.get(key) ?? null : null);
  const [error, setError] = useState("");

  function reload() {
    if (!hostId || !node) return;
    setError("");
    void fetchChoices(hostId, node, true).then(
      (next) => setChoices(next),
      (e) => setError(failText(e)),
    );
  }

  useEffect(() => {
    let stop = false;
    if (!hostId || !node) {
      setChoices(null);
      setError("");
      return;
    }
    const cached = choiceCache.get(key);
    setChoices(cached ?? null);
    setError("");
    if (cached) return;
    void fetchChoices(hostId, node).then(
      (next) => !stop && setChoices(next),
      (e) => !stop && setError(failText(e)),
    );
    return () => {
      stop = true;
    };
  }, [hostId, node, key]);

  return { choices, error, reload };
}
