// The two windows the + opens on the Docker page: check an address, and find what runs on your servers.
import { useState } from "preact/hooks";
import { read } from "../../api";
import { ask } from "../../modal";
import { errMessage, op, Status, useAction } from "../network/common";
import { CheckForm } from "../services/form";
import { AppIcon } from "../services/icons";

const host = (link: string) => link.replace(/^https?:\/\//, "").replace(/\/.*$/, "");

type Found = { name: string; address: string; insecure: boolean; expected: string };
type Row = Found & { server: string };

/** Ask every managed server which of its containers has a web page. Each answers for itself. */
function Finder() {
  const act = useAction();
  const [left, setLeft] = useState<number | null>(null);
  const [rows, setRows] = useState<Row[]>([]);
  const [missed, setMissed] = useState<string[]>([]);
  async function look() {
    setRows([]);
    setMissed([]);
    setLeft(1);
    let servers: { host_id: string; name: string }[] = [];
    try {
      servers = (await read<{ servers: typeof servers }>("docker.servers")).servers;
    } catch (e) {
      setMissed([errMessage(e)]);
    }
    setLeft(servers.length);
    await Promise.all(
      servers.map((s) =>
        read<{ apps: Found[] }>("services.find_apps", { host_id: s.host_id })
          .then((r) => setRows((now) => [...now, ...r.apps.map((a) => ({ ...a, server: s.name }))]), (e) => setMissed((m) => [...m, `${s.name}: ${errMessage(e)}`]))
          .finally(() => setLeft((n) => (n ?? 1) - 1)),
      ),
    );
  }
  const busy = left !== null && left > 0;
  return (
    <section aria-label="Find what runs on your servers">
      <p class="s">Looks at containers on your managed servers for a web page on a port of its own.</p>
      <div class="acts"><button type="button" class="bt" disabled={busy} onClick={() => void look()}>{busy ? `Looking… ${left} to go` : left === null ? "Look now" : "Look again"}</button></div>
      {left === 0 && !rows.length && !missed.length && <p class="s" role="status">Nothing new found.</p>}
      <Status error={act.error} note={act.note} />
      {missed.map((m) => <p class="error" role="alert" key={m}>{m}</p>)}
      {rows.length > 0 && (
        <ul class="rows">
          {rows.map((r) => (
            <li key={r.address}>
              <AppIcon icon="" name={r.name} size={20} />
              <span class="two"><strong>{r.name}</strong><small>{r.server} · {host(r.address)}</small></span>
              <button
                type="button"
                class="bt"
                disabled={act.busy}
                aria-label={`Add ${r.name}`}
                onClick={async () => {
                  const ok = await act.run(() => op("services.save", { kind: "web", address: r.address, name: r.name, insecure: r.insecure, expected: r.expected, link: "same" }), () => `${r.name} is checked from now on.`);
                  if (ok) setRows((now) => now.filter((x) => x !== r));
                }}
              >
                Add
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

export const openAddCheck = () => void ask<void>("Check an address", (close) => <CheckForm done={() => close()} />);
export const openFind = () => void ask<void>("Find what runs on your servers", () => <Finder />);
