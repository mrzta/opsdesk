// One form for every kind of check: what to check first, then only the fields that kind needs.
import { useState } from "preact/hooks";
import { useServices } from "../../store";
import type { Service } from "../../types";
import { errMessage, op, Status, useAction } from "../network/common";
import { APP_ICONS, AppIcon, iconFor } from "./icons";
import "../../../desktop/screens/devices/phone-machines.css";

export const RECORDS = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "PTR", "SRV", "SOA", "CAA"];
type Kind = "web" | "tcp" | "ping" | "dns";
const KINDS: [Kind, string, string][] = [
  ["web", "Website", "The page answers, and can hold a text you expect"],
  ["tcp", "Port", "Something accepts connections on a port"],
  ["ping", "Ping", "A machine answers a ping"],
  ["dns", "DNS", "A name has an answer, the right one if you give it"],
];

export const webAddress = (s: Service) =>
  `${s.kind}://${s.target.includes(":") ? `[${s.target}]` : s.target}${s.port === (s.kind === "https" ? 443 : 80) ? "" : `:${s.port}`}${s.path === "/" ? "" : s.path}`;
export const isWeb = (s: Service) => s.kind === "http" || s.kind === "https";
export const targetOf = (s: Service) => (isWeb(s) ? webAddress(s) : s.kind === "tcp" ? `${s.target}:${s.port}` : s.kind === "dns" ? `${s.record} ${s.target}` : s.target);

const empty = { kind: "web" as Kind, name: "", address: "", port: "", expected: "", text: "", insecure: false, record: "A", server: "", answer: "", link: "", section: "", icon: "" };

/** What saving an existing check sends when nothing in it changed. */
export const formOf = (s: Service) => ({
  ...empty,
  kind: (isWeb(s) ? "web" : s.kind) as Kind,
  name: s.name,
  address: isWeb(s) ? webAddress(s) : s.target,
  port: s.kind === "tcp" ? String(s.port) : "",
  expected: s.expected ? String(s.expected) : "",
  text: s.text,
  insecure: s.insecure,
  record: s.record,
  server: s.server,
  answer: s.answer,
  link: s.link,
  section: s.section,
  icon: s.icon,
});

export function CheckForm({ edit, done }: { edit?: Service; done?: (id: string) => void }) {
  const act = useAction();
  const { services } = useServices();
  const [show, setShow] = useState(edit ? !!edit.link : true);
  const [f, setF] = useState(() => (edit ? formOf(edit) : empty));
  const [trying, setTrying] = useState(false);
  const [said, setSaid] = useState<{ ok: boolean; text: string } | null>(null);
  const set = (more: Partial<typeof f>) => (setF({ ...f, ...more }), setSaid(null));
  // An app opens at the address that is checked, unless it has one of its own.
  const own = edit && isWeb(edit) ? webAddress(edit) : "";
  const link = show ? (f.link.trim() && f.link !== own ? f.link.trim() : "same") : "";
  const sent = { ...f, link };
  const ready = !!f.address.trim() && (f.kind !== "tcp" || !!f.port.trim() || /:\d+$/.test(f.address));

  async function test() {
    setTrying(true);
    setSaid(null);
    try {
      const r = await op<{ state: string; detail: string }>("services.try", sent);
      setSaid({ ok: r.state === "up", text: `${r.state === "up" ? "It works" : "It does not answer"}: ${r.detail}.` });
    } catch (e) {
      setSaid({ ok: false, text: errMessage(e) });
    } finally {
      setTrying(false);
    }
  }
  return (
    <form
      class="net-form svc-form"
      onSubmit={async (e) => {
        e.preventDefault();
        setSaid(null);
        const r = await act.run(
          () => op<{ check: { id: string; name: string }; state: string; detail: string }>("services.save", { ...sent, service_id: edit?.id ?? "" }),
          (x) => `${x.check.name} is checked every minute. ${x.state === "down" ? `Right now it does not answer: ${x.detail}.` : `Right now: ${x.detail}.`}`,
        );
        if (!r) return;
        if (!edit) setF({ ...empty, kind: f.kind });
        done?.(r.check.id);
      }}
    >
      <div class="seg" role="group" aria-label="What to check">
        {KINDS.map(([k, label]) => (
          <button key={k} type="button" aria-pressed={f.kind === k} onClick={() => (set({ kind: k }), !edit && setShow(k === "web"))}>{label}</button>
        ))}
      </div>
      <p class="s">{KINDS.find(([k]) => k === f.kind)![2]}.</p>
      <label class="field">
        <span>{f.kind === "web" ? "Address" : f.kind === "dns" ? "Name to look up" : "Name or IP address"}</span>
        <input
          autocapitalize="off"
          autocomplete="off"
          spellcheck={false}
          inputMode={f.kind === "web" ? "url" : undefined}
          placeholder={f.kind === "web" ? "https://photos.example.com" : f.kind === "dns" ? "example.com" : "192.168.1.20"}
          value={f.address}
          onInput={(e) => set({ address: e.currentTarget.value })}
        />
      </label>
      {f.kind === "tcp" && (
        <label class="field">
          <span>Port</span>
          <input inputMode="numeric" placeholder="22" value={f.port} onInput={(e) => set({ port: e.currentTarget.value })} />
        </label>
      )}
      {f.kind === "dns" && (
        <label class="field">
          <span>Kind of record</span>
          <select value={f.record} onChange={(e) => set({ record: e.currentTarget.value })}>
            {RECORDS.map((r) => <option key={r}>{r}</option>)}
          </select>
        </label>
      )}
      <label class="field">
        <span>What to call it</span>
        <input value={f.name} placeholder="Photos" onInput={(e) => set({ name: e.currentTarget.value })} />
      </label>
      <label class="check">
        <input type="checkbox" checked={show} onChange={(e) => setShow(e.currentTarget.checked)} />
        <span>It has a page: open it from here</span>
      </label>
      {show && (
        <>
          <label class="field">
            <span>Opens</span>
            <input autocapitalize="off" spellcheck={false} inputMode="url" placeholder={f.kind === "web" ? "The same address" : "https://nas.example.com"} value={f.link === own ? "" : f.link} onInput={(e) => set({ link: e.currentTarget.value })} />
          </label>
          <label class="field">
            <span>Group (optional)</span>
            <input list="app-groups" placeholder="Media" value={f.section} onInput={(e) => set({ section: e.currentTarget.value })} />
            <datalist id="app-groups">{[...new Set(services.map((s) => s.section).filter(Boolean))].map((g) => <option key={g} value={g} />)}</datalist>
          </label>
          <details class="more">
            <summary>Icon</summary>
            <div class="icon-pick" role="group" aria-label="Icon">
              {["", ...Object.keys(APP_ICONS)].map((k) => (
                <button key={k} type="button" aria-pressed={f.icon === k} aria-label={k || "Choose by name"} title={k || (iconFor(f.name) ? "Fits the name" : "First letter")} onClick={() => set({ icon: k })}>
                  <AppIcon icon={k} name={f.name || "A"} size={20} />
                </button>
              ))}
            </div>
          </details>
        </>
      )}
      {(f.kind === "web" || f.kind === "dns") && (
        <details class="more" open={!!edit && !!(f.text || f.expected || f.insecure || f.server || f.answer)}>
          <summary>More options</summary>
          {f.kind === "web" ? (
            <>
              <label class="field">
                <span>The page must contain</span>
                <input value={f.text} onInput={(e) => set({ text: e.currentTarget.value })} />
              </label>
              <label class="field">
                <span>Expected status code</span>
                <input inputMode="numeric" placeholder="Any page that works" value={f.expected} onInput={(e) => set({ expected: e.currentTarget.value })} />
              </label>
              <label class="check">
                <input type="checkbox" checked={f.insecure} onChange={(e) => set({ insecure: e.currentTarget.checked })} />
                <span>Accept its own certificate (Proxmox, routers)</span>
              </label>
            </>
          ) : (
            <>
              <label class="field">
                <span>The answer must be</span>
                <input value={f.answer} placeholder="Any answer" onInput={(e) => set({ answer: e.currentTarget.value })} />
              </label>
              <label class="field">
                <span>DNS server to ask</span>
                <input value={f.server} placeholder="This VPN's DNS" onInput={(e) => set({ server: e.currentTarget.value })} />
              </label>
            </>
          )}
        </details>
      )}
      <div class="btn-row">
        <button class="btn" type="submit" disabled={act.busy || trying || !ready}>{act.busy ? "Checking…" : edit ? "Save" : "Add"}</button>
        <button class="btn secondary" type="button" disabled={act.busy || trying || !ready} onClick={() => void test()}>{trying ? "Testing…" : "Test only"}</button>
      </div>
      {said && <p role="status" class={said.ok ? "ok-note" : "error"}>{said.text}</p>}
      <Status error={act.error} note={act.note} />
    </form>
  );
}
