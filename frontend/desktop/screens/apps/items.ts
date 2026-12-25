// The rows of the Docker list: stacks, containers without one and the checks that belong to no stack;
// or, under Containers, every container by server. The order is the model's: problems first.
import type { Service, Tone } from "../../../src/types";
import type { DockerRows, StackRow } from "../../../src/stack-model";
import type { Answer, Box, Server } from "./types";
import { cap, targetOf } from "./types";

type Row = { key: string; name: string; where: string; group: string; tone: Tone; label: string; search: string };
export type Item =
  | (Row & { kind: "check"; check: Service })
  | (Row & { kind: "stack"; row: StackRow })
  | (Row & { kind: "container"; container: Box; hostId: string; serverName: string });

export const checkKey = (id: string) => `check:${id}`;
export const containerKey = (hostId: string, name: string) => `container:${hostId}\u0000${name}`;

function containerItem(hostId: string, serverName: string, c: Box, group: string): Item {
  return { key: containerKey(hostId, c.name), kind: "container", name: c.name, where: serverName, group, tone: c.tone, label: cap(c.word), search: `${c.image} ${c.stack} ${c.status}`, container: c, hostId, serverName };
}

export function stackItems(rows: DockerRows): Item[] {
  return [
    ...rows.stacks.map((r): Item => ({
      key: r.key,
      kind: "stack",
      name: r.name,
      where: r.hostName,
      group: "Stacks",
      tone: r.note ? "bad" : r.state.tone,
      label: r.note || r.state.word,
      search: `${r.stack?.path ?? ""} ${(r.containers ?? []).map((c) => `${c.name} ${c.image}`).join(" ")} ${r.checks.map((c) => `${c.name} ${targetOf(c)} ${c.link}`).join(" ")}`,
      row: r,
    })),
    ...rows.loose.map((l) => containerItem(l.hostId, l.hostName, l.box, "Containers without a stack")),
    ...rows.other.map((s): Item => ({ key: checkKey(s.id), kind: "check", name: s.name, where: targetOf(s), group: "Other checks", tone: s.state.tone, label: s.state.label, search: `${s.kind_label} ${s.link} ${s.section}`, check: s })),
  ];
}

export function containerItems(servers: Server[] | null, answers: Record<string, Answer>): Item[] {
  return (servers ?? []).flatMap((s) =>
    [...(answers[s.host_id]?.containers ?? [])]
      .sort((a, b) => Number(a.tone !== "bad") - Number(b.tone !== "bad") || a.name.localeCompare(b.name))
      .map((c) => containerItem(s.host_id, s.name, c, s.name)),
  );
}

export function filterItems(items: Item[], query: string): Item[] {
  const q = query.trim().toLowerCase();
  if (!q) return items;
  return items.filter((i) => `${i.name} ${i.where} ${i.group} ${i.search}`.toLowerCase().includes(q));
}

export function groupItems(items: Item[]): { group: string; rows: Item[] }[] {
  const map = new Map<string, Item[]>();
  for (const item of items) {
    const rows = map.get(item.group) ?? [];
    rows.push(item);
    map.set(item.group, rows);
  }
  return [...map.entries()].map(([group, rows]) => ({ group, rows }));
}
