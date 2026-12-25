// The window that adds a check or changes one.
import { useState } from "preact/hooks";
import { call } from "../../../src/api";
import { ask } from "../../../src/modal";
import { useServices } from "../../../src/store";
import { loadServices } from "../../../src/store";
import type { Service } from "../../../src/types";
import { APP_ICONS, iconFor } from "../../../src/views/services/icons";
import { errText, StatusLine } from "./common";
import { CheckIcon } from "./icon";
import { isWeb, RECORDS, webAddress } from "./types";

type Kind = "web" | "tcp" | "ping" | "dns";
const KINDS: [Kind, string, string][] = [
  ["web", "Website", "The page answers, and can hold a text you expect"],
  ["tcp", "Port", "Something accepts connections on a port"],
  ["ping", "Ping", "A machine answers a ping"],
  ["dns", "DNS", "A name has an answer, the right one if you give it"],
];
const empty = {
  kind: "web" as Kind,
  name: "",
  address: "",
  port: "",
  expected: "",
  text: "",
  insecure: false,
  record: "A",
  server: "",
  answer: "",
  link: "",
  section: "",
  icon: "",
};
function formOf(s: Service) {
  return {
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
  };
}

type Saved = { id: string; text: string };

export function openCheckForm(edit?: Service) {
  return ask<Saved>(edit ? `Change ${edit.name}` : "Add a check", (close) => <CheckFormWindow edit={edit} close={close} />, true);
}

function CheckFormWindow({ edit, close }: { edit?: Service; close: (saved?: Saved) => void }) {
  const { services } = useServices();
  const [show, setShow] = useState(edit ? !!edit.link : true);
  const [f, setF] = useState(() => (edit ? formOf(edit) : empty));
  const [busy, setBusy] = useState(false);
  const [trying, setTrying] = useState(false);
  const [error, setError] = useState("");
  const [said, setSaid] = useState<{ ok: boolean; text: string } | null>(null);
  const set = (more: Partial<typeof f>) => {
    setF({ ...f, ...more });
    setSaid(null);
  };
  const own = edit && isWeb(edit) ? webAddress(edit) : "";
  const link = show ? (f.link.trim() && f.link !== own ? f.link.trim() : "same") : "";
  const sent = { ...f, link };
  const ready = !!f.address.trim() && (f.kind !== "tcp" || !!f.port.trim() || /:\d+$/.test(f.address));

  async function test() {
    setTrying(true);
    setSaid(null);
    try {
      const r = await call<{ state: string; detail: string }>("services.try", sent);
      setSaid({ ok: r.state === "up", text: `${r.state === "up" ? "It works" : "It does not answer"}: ${r.detail}.` });
    } catch (e) {
      setSaid({ ok: false, text: errText(e) });
    } finally {
      setTrying(false);
    }
  }

  async function save(e: Event) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const r = await call<{ check: { id: string; name: string }; state: string; detail: string }>("services.save", {
        ...sent,
        service_id: edit?.id ?? "",
      });
      await loadServices();
      close({
        id: r.check.id,
        text: `${r.check.name} is checked every minute. ${r.state === "down" ? `Right now it does not answer: ${r.detail}.` : `Right now: ${r.detail}.`}`,
      });
    } catch (x) {
      setError(errText(x));
      setBusy(false);
    }
  }

  return (
    <form class="dk-form ap-form" onSubmit={save}>
      <div class="ap-seg" role="group" aria-label="What to check">
        {KINDS.map(([k, label]) => (
          <button
            key={k}
            type="button"
            aria-pressed={f.kind === k}
            class={f.kind === k ? "on" : ""}
            onClick={() => {
              set({ kind: k });
              if (!edit) setShow(k === "web");
            }}
          >
            {label}
          </button>
        ))}
      </div>
      <p>{KINDS.find(([k]) => k === f.kind)![2]}.</p>
      <label class="dk-field">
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
        <label class="dk-field">
          <span>Port</span>
          <input inputMode="numeric" placeholder="22" value={f.port} onInput={(e) => set({ port: e.currentTarget.value })} />
        </label>
      )}
      {f.kind === "dns" && (
        <label class="dk-field">
          <span>Kind of record</span>
          <select value={f.record} onChange={(e) => set({ record: e.currentTarget.value })}>
            {RECORDS.map((r) => <option key={r}>{r}</option>)}
          </select>
        </label>
      )}
      <label class="dk-field">
        <span>What to call it</span>
        <input value={f.name} placeholder="Photos" onInput={(e) => set({ name: e.currentTarget.value })} />
      </label>
      <label class="ap-check">
        <input type="checkbox" checked={show} onChange={(e) => setShow(e.currentTarget.checked)} />
        <span>It has a page: open it from here</span>
      </label>
      {show && (
        <>
          <label class="dk-field">
            <span>Opens</span>
            <input
              autocapitalize="off"
              spellcheck={false}
              inputMode="url"
              placeholder={f.kind === "web" ? "The same address" : "https://nas.example.com"}
              value={f.link === own ? "" : f.link}
              onInput={(e) => set({ link: e.currentTarget.value })}
            />
          </label>
          <label class="dk-field">
            <span>Group (optional)</span>
            <input list="ap-app-groups" placeholder="Media" value={f.section} onInput={(e) => set({ section: e.currentTarget.value })} />
            <datalist id="ap-app-groups">
              {[...new Set(services.map((s) => s.section).filter(Boolean))].map((g) => <option key={g} value={g} />)}
            </datalist>
          </label>
          <details class="ap-more">
            <summary>Icon</summary>
            <div class="ap-iconpick" role="group" aria-label="Icon">
              {["", ...Object.keys(APP_ICONS)].map((k) => (
                <button
                  key={k}
                  type="button"
                  aria-pressed={f.icon === k}
                  aria-label={k || "Choose by name"}
                  title={k || (iconFor(f.name) ? "Fits the name" : "First letter")}
                  onClick={() => set({ icon: k })}
                >
                  <CheckIcon service={{ icon: k, name: f.name || "A" }} size={18} />
                </button>
              ))}
            </div>
          </details>
        </>
      )}
      {(f.kind === "web" || f.kind === "dns") && (
        <details class="ap-more" open={!!edit && !!(f.text || f.expected || f.insecure || f.server || f.answer)}>
          <summary>More options</summary>
          {f.kind === "web" ? (
            <>
              <label class="dk-field">
                <span>The page must contain</span>
                <input value={f.text} onInput={(e) => set({ text: e.currentTarget.value })} />
              </label>
              <label class="dk-field">
                <span>Expected status code</span>
                <input inputMode="numeric" placeholder="Any page that works" value={f.expected} onInput={(e) => set({ expected: e.currentTarget.value })} />
              </label>
              <label class="ap-check">
                <input type="checkbox" checked={f.insecure} onChange={(e) => set({ insecure: e.currentTarget.checked })} />
                <span>Accept its own certificate (Proxmox, routers)</span>
              </label>
            </>
          ) : (
            <>
              <label class="dk-field">
                <span>The answer must be</span>
                <input value={f.answer} placeholder="Any answer" onInput={(e) => set({ answer: e.currentTarget.value })} />
              </label>
              <label class="dk-field">
                <span>DNS server to ask</span>
                <input value={f.server} placeholder="This VPN's DNS" onInput={(e) => set({ server: e.currentTarget.value })} />
              </label>
            </>
          )}
        </details>
      )}
      <div class="ap-actions">
        <button class="dk-btn primary" type="submit" disabled={busy || trying || !ready}>{busy ? "Checking…" : edit ? "Save" : "Add"}</button>
        <button class="dk-btn" type="button" disabled={busy || trying || !ready} onClick={() => void test()}>{trying ? "Testing…" : "Test only"}</button>
      </div>
      {said && <p role="status" class={said.ok ? "ap-ok" : "ap-err"}>{said.text}</p>}
      <StatusLine error={error} note="" />
    </form>
  );
}
