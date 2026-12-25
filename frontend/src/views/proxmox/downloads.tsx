// Windows for getting a container template from Proxmox's catalog, or an ISO from an https link.
import { useEffect, useState } from "preact/hooks";
import { call, read } from "../../api";
import { ask } from "../../modal";
import { storageFor, storageWithMostFree, type PveAppliance } from "./data";
import { Field, OptionsGate, Status, useSubmit } from "./bits";
import { failText } from "../../crash";

export function ApplianceList({ hostId, node, storage, close, onDone }: { hostId: string; node: string; storage: string; close: () => void; onDone?: () => void }) {
  const [items, setItems] = useState<PveAppliance[] | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  useEffect(() => {
    let stop = false;
    read<{ items: PveAppliance[] }>("proxmox.appliances", { host_id: hostId, node }).then(
      (r) => !stop && setItems(r.items),
      (e) => !stop && setError(failText(e)),
    );
    return () => {
      stop = true;
    };
  }, [hostId, node]);
  async function download(a: PveAppliance) {
    setBusy(a.template);
    setError("");
    try {
      await call("proxmox.appliance_download", { host_id: hostId, node, storage, template: a.template });
      close();
      onDone?.();
    } catch (e) {
      setError(failText(e));
      setBusy("");
    }
  }
  if (error) return <p class="dk-err" role="alert">{error}</p>;
  if (!items) return <p class="dk-muted" role="status">Reading container templates…</p>;
  return (
    <>
      {!storage && <p class="px-warn">No storage on this host takes container templates.</p>}
      {items.length === 0 && <p class="dk-muted">No container templates can be downloaded from Proxmox.</p>}
      {items.length > 0 && (
        <ul class="px-rows">
          {items.map((a) => (
            <li key={a.template}>
              <span class="px-two">
                <strong>{a.headline || a.os || a.template}</strong>
                <small class="px-mono">{a.template}</small>
              </span>
              <button type="button" class="dk-btn" disabled={!storage || !!busy} onClick={() => void download(a)}>
                {busy === a.template ? "Starting…" : "Download"}
              </button>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

function ApplianceChoice({ hostId, node, stores, first, close, onDone }: { hostId: string; node: string; stores: string[]; first: string; close: () => void; onDone?: () => void }) {
  const [storage, setStorage] = useState(first);
  return (
    <div class="dk-form">
      <p class="dk-muted">Download a template from Proxmox's catalog, then create a container from it.</p>
      <Field label="Storage">
        <select value={storage} onChange={(e) => setStorage(e.currentTarget.value)}>
          {stores.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
      </Field>
      <ApplianceList hostId={hostId} node={node} storage={storage} close={close} onDone={onDone} />
      <div class="dk-actions"><button type="button" class="dk-btn" onClick={close}>Close</button></div>
    </div>
  );
}

export function openApplianceDownload(ctx: { hostId: string; hostName: string; node: string; onDone?: () => void }) {
  void ask<void>("Container template", (close) => (
    <OptionsGate hostId={ctx.hostId} node={ctx.node}>
      {(options) => (
        <ApplianceChoice
          hostId={ctx.hostId}
          node={ctx.node}
          stores={storageFor(options, "vztmpl").map((s) => s.storage)}
          first={storageWithMostFree(options, "vztmpl")}
          close={() => close()}
          onDone={ctx.onDone}
        />
      )}
    </OptionsGate>
  ), true);
}

function IsoFields({ hostId, node, stores, first, close, onDone }: { hostId: string; node: string; stores: string[]; first: string; close: () => void; onDone?: () => void }) {
  const [storage, setStorage] = useState(first);
  const [url, setUrl] = useState("");
  const [filename, setFilename] = useState("");
  const [named, setNamed] = useState(false);
  const { busy, error, submit } = useSubmit(close, onDone);
  return (
    <form
      class="dk-form"
      onSubmit={(e) => {
        e.preventDefault();
        void submit(() => call("proxmox.iso_download", { host_id: hostId, node, storage, url: url.trim(), filename: filename.trim() }));
      }}
    >
      <p class="dk-muted">Proxmox downloads the image straight from its https link. The file name must end in .iso.</p>
      <Field label="Storage">
        <select value={storage} onChange={(e) => setStorage(e.currentTarget.value)}>
          {stores.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
      </Field>
      <Field label="Address (https)">
        <input
          value={url}
          onInput={(e) => {
            const v = e.currentTarget.value;
            setUrl(v);
            if (!named) {
              const tail = v.split("?")[0].split("/").pop() || "";
              setFilename(tail.endsWith(".iso") ? tail : "");
            }
          }}
          placeholder="https://example.com/linux.iso"
          spellcheck={false}
          required
        />
      </Field>
      <Field label="File name">
        <input value={filename} onInput={(e) => (setNamed(true), setFilename(e.currentTarget.value))} placeholder="linux.iso" spellcheck={false} required />
      </Field>
      <Status error={error} note="" />
      <div class="dk-actions">
        <button type="submit" class="dk-btn primary" disabled={busy || !stores.length || !url.trim() || !filename.trim()}>{busy ? "Starting…" : "Download"}</button>
        <button type="button" class="dk-btn" disabled={busy} onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function openIsoDownload(ctx: { hostId: string; hostName: string; node: string; onDone?: () => void }) {
  void ask<void>("System image (ISO)", (close) => (
    <OptionsGate hostId={ctx.hostId} node={ctx.node}>
      {(options) => (
        <IsoFields
          hostId={ctx.hostId}
          node={ctx.node}
          stores={storageFor(options, "iso").map((s) => s.storage)}
          first={storageWithMostFree(options, "iso")}
          close={() => close()}
          onDone={ctx.onDone}
        />
      )}
    </OptionsGate>
  ), true);
}
