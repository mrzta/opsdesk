// Shared small pieces for the Apps screen: actions, status lines and confirm windows.
import { useEffect, useState } from "preact/hooks";
import { ApiFailure, call, read } from "../../../src/api";
import { ask } from "../../../src/modal";
import { loadServices } from "../../../src/store";
import type { Service } from "../../../src/types";
import { openPage } from "../../nav";
import { stackRunNote } from "../../../src/views/updates/common";
import type { Act, Box, Line, Stack } from "./types";
import { failText } from "../../../src/crash";

export function errText(e: unknown): string {
  return failText(e);
}

export function StatusLine({ error, note }: { error: string; note: string }) {
  return (
    <>
      {error && <p class="ap-err" role="alert">{error}</p>}
      {note && <p class="ap-ok" role="status">{note}</p>}
    </>
  );
}

export function useAct(refresh?: () => void) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  async function run<T>(fn: () => Promise<T>, done?: (r: T) => string): Promise<T | undefined> {
    setBusy(true);
    setError("");
    setNote("");
    try {
      const r = await fn();
      setNote(done ? done(r) : "Saved.");
      refresh?.();
      return r;
    } catch (e) {
      setError(errText(e));
      return undefined;
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, note, run, clear: () => (setError(""), setNote("")) };
}

export async function confirmAsk(title: string, text: string, label: string): Promise<boolean> {
  const yes = await ask<boolean>(title, (close) => (
    <>
      <p class="ap-muted">{text}</p>
      <div class="ap-actions">
        <button type="button" class="dk-btn danger" onClick={() => close(true)}>{label}</button>
        <button type="button" class="dk-btn" onClick={() => close()}>Cancel</button>
      </div>
    </>
  ));
  return !!yes;
}

export async function checkNow(s: Service): Promise<string> {
  const r = await call<{ state: string; detail: string }>("services.check", { service_id: s.id });
  await loadServices();
  return r.state === "down" ? `It does not answer: ${r.detail}.` : `It answers: ${r.detail}.`;
}

export async function pauseCheck(s: Service, paused: boolean): Promise<string> {
  await call("services.pause", { service_id: s.id, paused });
  await loadServices();
  return paused ? "Paused. No checks and no alerts until you resume it." : "Checked every minute again.";
}

export async function removeCheck(s: Service): Promise<string> {
  await call("services.remove", { service_id: s.id });
  await loadServices();
  return "Removed.";
}

export async function stackAuto(s: Stack): Promise<string> {
  const auto = s.updates !== "auto";
  await call("patching.stack_auto", { host_id: s.host_id, path: s.path, auto });
  return auto ? `${s.name}: automatic updates on.` : `${s.name}: automatic updates off.`;
}

/** Asks why an update should run although updates are paused; empty when the user gives up. */
async function pausedReason(text: string): Promise<string> {
  let reason = "";
  const yes = await ask<boolean>("Updates are paused", (close) => (
    <form class="dk-form" onSubmit={(e) => (e.preventDefault(), close(true))}>
      <p>{text}</p>
      <label class="dk-field">
        <span>Why update anyway?</span>
        <input required maxLength={200} onInput={(e) => (reason = e.currentTarget.value.trim())} />
      </label>
      <div class="dk-actions">
        <button type="submit" class="dk-btn primary">Update anyway</button>
        <button type="button" class="dk-btn" onClick={() => close()}>Cancel</button>
      </div>
    </form>
  ));
  return yes ? reason : "";
}

export async function updateStack(s: Stack): Promise<string> {
  const input = { host_id: s.host_id, targets: [s.path] };
  let r: unknown;
  try {
    r = await call("patching.stacks_run", input);
  } catch (e) {
    if (!(e instanceof ApiFailure) || e.error.code !== "frozen") throw e;
    const override = await pausedReason(e.error.message);
    if (!override) throw e;
    r = await call("patching.stacks_run", { ...input, override });
  }
  return stackRunNote(r, s.name);
}

export async function containerAct(hostId: string, name: string, act: Act): Promise<Box> {
  const r = await call<{ container: Box }>("docker.act", { host_id: hostId, name, act });
  return r.container;
}

export function saveLines(name: string, lines: Line[]) {
  const url = URL.createObjectURL(new Blob([lines.map((l) => `${l[0]} ${l[1]}\n`).join("")], { type: "text/plain" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = `${name}.log`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function saveText(name: string, text: string, mime = "text/plain") {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function ExplainButton({ kind, subject, label }: { kind: string; subject: string; label: string }) {
  const [on, setOn] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    let stop = false;
    read<{ areas: string[] }>("ai.ready").then((r) => !stop && setOn(r.areas.includes("explain")), () => {});
    return () => void (stop = true);
  }, []);
  if (!on) return null;
  async function start() {
    setBusy(true);
    setError("");
    try {
      const r = await call<{ id: string }>("explain.start", { kind, ref: subject }, true);
      openPage(`/ask/${encodeURIComponent(r.id)}`);
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <button type="button" class="ap-btn" disabled={busy} onClick={() => void start()}>{busy ? "Starting…" : label}</button>
      {error && <p class="ap-err" role="alert">{error}</p>}
    </>
  );
}
