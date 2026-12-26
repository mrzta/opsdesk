// A public VPN as an exit node: Private Internet Access with your account, or the WireGuard file any other
// provider gives you. Shared by the phone page and the computer screen; each passes its own class names.
import { useEffect, useState } from "preact/hooks";
import { call, read } from "../../api";
import { failText } from "../../crash";

type Kit = { form: string; field: string; muted: string; error: string; row: string; go: string; no: string };
type Run = { busy: boolean; run: <T>(fn: () => Promise<T>, done: (r: T) => string) => Promise<T | undefined> };
type Places = { places: { id: string; name: string; country: string }[]; account: boolean };

export const removeProvider = (name: string) => call<{ name: string }>("links.provider_remove", { name });

/** What the exit node list says about one of them. */
export const offersOf = (n: { exit: boolean; lans: string[]; provider?: string; place?: string }) =>
  n.provider
    ? n.provider === "pia" ? `Private Internet Access, ${n.place}` : `Public VPN, ${n.place}`
    : [n.exit && "Exit node", ...n.lans].filter(Boolean).join(", ");

export function AddProvider({ kit, act, close }: { kit: Kit; act: Run; close: () => void }) {
  const [kind, setKind] = useState<"pia" | "file">("pia");
  const [d, setD] = useState<Places | null>(null);
  const [error, setError] = useState("");
  const [other, setOther] = useState(false); // another account than the saved one
  const [v, setV] = useState({ username: "", password: "", place: "", name: "", file: "" });
  const load = () => {
    setError("");
    read<Places>("links.provider_places").then(setD, (e) => setError(failText(e)));
  };
  useEffect(load, []);
  const set = (key: keyof typeof v) => (e: { currentTarget: { value: string } }) => setV({ ...v, [key]: e.currentTarget.value });
  const saved = !!d?.account && !other;
  const input = kind === "pia" ? { kind, place: v.place, ...(saved ? {} : { username: v.username, password: v.password }) } : { kind, name: v.name, file: v.file };
  const ready = kind === "pia" ? !!v.place && (saved || (!!v.username && !!v.password)) : !!v.name && !!v.file;
  return (
    <form
      class={kit.form}
      autocomplete="off"
      onKeyDown={(e) => e.key === "Escape" && close()}
      onSubmit={async (e) => {
        e.preventDefault();
        const r = await act.run(() => call<{ name: string }>("links.provider_add", input), (x) => `${x.name} is ready. Choose it for a device under Connected.`);
        if (r) close();
      }}
    >
      <label class={kit.field}>
        <span>Provider</span>
        <select value={kind} onChange={(e) => setKind(e.currentTarget.value as "pia" | "file")}>
          <option value="pia">Private Internet Access</option>
          <option value="file">Another provider, with its WireGuard file</option>
        </select>
      </label>
      {kind === "pia" ? (
        <>
          {saved ? (
            <p class={kit.muted}>Your saved account is used. <button type="button" class="link" onClick={() => setOther(true)}>Use another one</button></p>
          ) : (
            <>
              <label class={kit.field}><span>Username</span><input value={v.username} placeholder="p1234567" autocomplete="off" autocapitalize="none" spellcheck={false} onInput={set("username")} /></label>
              <label class={kit.field}><span>Password</span><input type="password" value={v.password} autocomplete="new-password" onInput={set("password")} /></label>
            </>
          )}
          <label class={kit.field}>
            <span>Place</span>
            <select value={v.place} disabled={!d} onChange={set("place")}>
              <option value="">{d ? "Choose a place" : error ? "Not available" : "Loading places…"}</option>
              {d?.places.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
          </label>
          {error && <p class={kit.error} role="alert">{error} <button type="button" class="link" onClick={load}>Try again</button></p>}
          {!saved && <p class={kit.muted}>The account is saved encrypted on your server and only sent to Private Internet Access.</p>}
        </>
      ) : (
        <>
          <label class={kit.field}><span>Name</span><input value={v.name} maxLength={32} placeholder="Mullvad-Sweden" autocomplete="off" onInput={set("name")} /></label>
          <label class={kit.field}>
            <span>WireGuard file from your provider</span>
            <input type="file" accept=".conf,text/plain" onChange={async (e) => {
              const f = e.currentTarget.files?.[0];
              if (f) setV({ ...v, name: v.name || f.name.replace(/\.[^.]*$/, "").replace(/[^A-Za-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 32), file: (await f.text()).slice(0, 9000) });
            }} />
          </label>
          <p class={kit.muted}>Use a file made for this server only, not one a device already uses.</p>
        </>
      )}
      <div class={kit.row}>
        <button type="submit" class={kit.go} disabled={act.busy || !ready}>{act.busy ? "Connecting…" : "Add"}</button>
        <button type="button" class={kit.no} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}
