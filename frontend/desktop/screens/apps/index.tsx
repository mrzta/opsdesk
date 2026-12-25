// Docker: stacks first, each with the check of its address; containers and registries are the other parts.
import { useEffect, useRef, useState } from "preact/hooks";
import { useDocker } from "../../../src/docker-data";
import { usePlus } from "../../../src/plus";
import { checksStaleNote, stackRowKey } from "../../../src/stack-model";
import { loadServices, useTick } from "../../../src/store";
import { connectRegistry } from "../../../src/views/docker/connect";
import { onPhone } from "../../bridge";
import { dockerStatus } from "../../../src/views/docker/status";
import { dockerTabs } from "../../../src/views/docker/tabs";
import { PageHead } from "../../../src/page-head";
import { openPage } from "../../nav";
import { closeItem, openItem, useItemScroll } from "./phone";
import { CheckDetail } from "./check-detail";
import { openCheckForm } from "./check-form";
import { confirmAsk, containerAct, errText, pauseCheck, removeCheck, stackAuto, updateStack, checkNow } from "./common";
import { ContainerDetail } from "./container-detail";
import { AppsList } from "./list";
import { checkKey, containerItems, containerKey, filterItems, stackItems, type Item } from "./items";
import { RowMenu, type MenuItem } from "./menu";
import { RegistryPage } from "./registry";
import { StackDetail } from "./stack-detail";
import { openFindApps } from "./tools";
import type { Act, Box, Server, Stack } from "./types";
import { decodePart, up } from "./types";
import "./ap.css";
import "./phone-docker-work.css";
import "./phone-apps.css";

type RegistryHint = { cid?: string; repo?: string };
function parsePath(path: string): { sel?: string; checkId?: string; missingCheck?: string; registry?: RegistryHint } {
  const parts = path.split("/").filter(Boolean).map(decodePart);
  if (parts[0] !== "apps") return {};
  if (parts[1] === "checks" && parts[2]) {
    if (!/^svc-[0-9a-f]{8}$/.test(parts[2])) return { missingCheck: parts[2] };
    return { sel: checkKey(parts[2]), checkId: parts[2] };
  }
  if (parts[1] === "containers" && parts[2] && parts[3]) return { sel: containerKey(parts[2], parts[3]) };
  if (parts[1] === "stacks" && parts[2] && parts[3]) return { sel: stackRowKey(parts[2], parts[3]) };
  if (parts[1] === "registries") {
    if (parts[2] && parts[3] === "r") return { registry: { cid: parts[2], repo: parts.slice(4).join("/") } };
    if (parts[2]) return { registry: { cid: parts[2] } };
    return { registry: {} };
  }
  return {};
}

/** The address of a row, from its key: the other way round from parsePath. */
function pathOf(key: string): string {
  const [kind, rest] = [key.slice(0, key.indexOf(":")), key.slice(key.indexOf(":") + 1)];
  return `/apps/${kind}s/${rest.split("\u0000").map(encodeURIComponent).join("/")}`;
}

export function Screen({ path }: { path: string }) {
  const parsed = parsePath(path);
  const docker = useDocker(true);
  const status = dockerStatus(docker);
  if (parsed.missingCheck) {
    return (
      <div class="ap-screen">
        <PageHead title="Docker" status={status?.text} tone={status?.tone} tabs={dockerTabs("stacks")} />
        <div class="ap-content">
          <p class="ap-err" role="alert">That check does not exist.</p>
          <div><button type="button" class="ap-btn" onClick={() => openPage("/apps")}>Back to Docker</button></div>
        </div>
      </div>
    );
  }
  const registry = parsed.registry;
  if (registry) {
    return <RegistryPage key={path} initial={registry} status={status} />;
  }
  return <Running path={path} docker={docker} status={status} />;
}

// "New stack" is on the screen that makes stacks, which may still be loading.
function startStack() {
  openPage("/stacks");
  let tries = 0;
  const look = setInterval(() => {
    const button = document.querySelector<HTMLButtonElement>('[data-plus="Stack"]:not(:disabled)');
    button?.click();
    if (button || ++tries > 40) clearInterval(look);
  }, 100);
}

function Running({ path, docker, status }: {
  path: string;
  docker: ReturnType<typeof useDocker>;
  status: ReturnType<typeof dockerStatus>;
}) {
  const { services, servicesLoaded, servicesError, devices, servers, answers, errors, loading, loadFleet, askServer, updateContainer } = docker;
  const part = path.startsWith("/apps/containers") ? "containers" : "stacks";
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string | null>(() => parsePath(path).sel ?? null);
  const [menu, setMenu] = useState<{ x: number; y: number; item: Item } | null>(null);
  const [flash, setFlash] = useState<{ text: string; bad?: boolean } | null>(null);
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);
  const detailRef = useRef<HTMLElement>(null);
  useTick(15);

  useEffect(() => {
    const hint = parsePath(path);
    if (hint.sel) setSelected(hint.sel);
  }, [path]);

  const items = part === "containers" ? containerItems(servers, answers) : stackItems(docker);

  const parsed = parsePath(path);
  // On a phone an item named in the address covers the list.
  const opened = parsed.sel ?? "";
  const listPath = part === "containers" ? "/apps/containers" : "/apps";
  useItemScroll(opened);
  const open = (key: string) => {
    setSelected(key);
    if (onPhone()) openItem(pathOf(key), listPath);
  };
  const missingNamedCheck =
    !!parsed.checkId &&
    selected === checkKey(parsed.checkId) &&
    servicesLoaded &&
    !servicesError &&
    !services.some((s) => s.id === parsed.checkId);
  // A check that belongs to a stack is on that stack's page.
  const owner = docker.stacks.find((r) => r.checks.some((c) => checkKey(c.id) === selected))?.key;
  useEffect(() => {
    if (owner) return void setSelected(owner);
    if (missingNamedCheck || !items.length) return;
    // A container opened from its stack stays open under Stacks.
    if (selected && (items.some((i) => i.key === selected) || selected.startsWith("container:"))) return;
    // A named check or stack is waited for until every server has answered.
    if (selected && (loading || !docker.answered)) return;
    if (opened && onPhone()) return; // what was opened is gone; another one in its place would mislead
    const first = filterItems(items, query)[0];
    if (first) setSelected(first.key);
  }, [items, selected, query, loading, missingNamedCheck, owner, docker.answered]);

  const chosen = items.find((i) => i.key === selected) ?? containerItems(servers, answers).find((i) => i.key === selected) ?? null;
  const hostAddress = (hostId: string) => devices.find((d) => d.id === hostId || d.host_id === hostId)?.address ?? "";
  const serverFor = (hostId: string, name: string): Server => servers?.find((s) => s.host_id === hostId) ?? { host_id: hostId, name };
  const retryHost = (hostId: string) => void askServer(hostId);

  async function editCheck(s: Parameters<typeof openCheckForm>[0]) {
    const saved = await openCheckForm(s);
    if (saved) {
      setSelected(checkKey(saved.id));
      setFlash({ text: saved.text });
    }
  }

  async function addCheck() {
    const saved = await openCheckForm();
    if (saved) {
      setSelected(checkKey(saved.id));
      setFlash({ text: saved.text });
    }
  }

  async function quickCheck(s: Extract<Item, { kind: "check" }>["check"], act: "check" | "pause" | "resume") {
    if (busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    try {
      const text = act === "check" ? await checkNow(s) : await pauseCheck(s, act === "pause");
      setFlash({ text });
    } catch (e) {
      setFlash({ text: errText(e), bad: true });
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }

  async function removeCheckAsk(s: Extract<Item, { kind: "check" }>["check"]) {
    if (busyRef.current) return;
    const ok = await confirmAsk(`Remove ${s.name}?`, "Its uptime history and outages go with it.", "Remove");
    if (!ok || busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    try {
      await removeCheck(s);
      if (selected === checkKey(s.id)) setSelected(null);
      setFlash({ text: `${s.name} removed.` });
    } catch (e) {
      setFlash({ text: errText(e), bad: true });
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }

  async function quickStackAuto(st: Stack) {
    if (busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    try {
      const text = await stackAuto(st);
      await loadFleet();
      setFlash({ text });
    } catch (e) {
      setFlash({ text: errText(e), bad: true });
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }

  async function quickStackUpdate(st: Stack) {
    if (busyRef.current) return;
    const ok = await confirmAsk(
      `Update ${st.name} on ${st.host_name}?`,
      "Pulls the newest images and restarts the stack. If it is not healthy afterwards, the old images are put back.",
      "Update now",
    );
    if (!ok || busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    try {
      const text = await updateStack(st);
      await loadFleet();
      void askServer(st.host_id);
      setFlash({ text });
    } catch (e) {
      setFlash({ text: errText(e), bad: true });
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }

  async function quickContainer(hostId: string, c: Box, act: Act) {
    if (busyRef.current) return;
    if (act !== "start") {
      const ok = await confirmAsk(
        `${act === "restart" ? "Restart" : "Stop"} ${c.name}?`,
        act === "restart" ? "It is away for a few seconds." : "It stays stopped until you start it again.",
        act === "restart" ? "Restart" : "Stop",
      );
      if (!ok || busyRef.current) return;
    }
    busyRef.current = true;
    setBusy(true);
    try {
      const updated = await containerAct(hostId, c.name, act);
      updateContainer(hostId, updated);
      if (act !== "stop" && !up(updated)) setFlash({ text: `${c.name} was started but stopped again. Its log says why.`, bad: true });
      else setFlash({ text: `${c.name} ${act === "restart" ? "restarted" : act === "stop" ? "stopped" : "started"}.` });
    } catch (e) {
      setFlash({ text: errText(e), bad: true });
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }

  function menuFor(item: Item): MenuItem[] {
    if (item.kind === "check") {
      const s = item.check;
      return [
        { label: s.state.key === "paused" ? "Resume" : "Pause", off: busy, run: () => void quickCheck(s, s.state.key === "paused" ? "resume" : "pause") },
        ...(s.state.key === "paused" ? [] : [{ label: "Check now", off: busy, run: () => void quickCheck(s, "check") }]),
        { label: "Change", run: () => void editCheck(s) },
        { label: "Remove", danger: true, off: busy, run: () => void removeCheckAsk(s) },
      ];
    }
    if (item.kind === "stack") {
      const st = item.row.stack;
      const out: MenuItem[] = item.row.checks
        .filter((c) => c.state.key !== "paused")
        .map((c) => ({ label: item.row.checks.length > 1 ? `Check ${c.name} now` : "Check now", off: busy, run: () => void quickCheck(c, "check") }));
      if (!st) return out;
      if (st.updates !== "self" && !st.locked) {
        out.push({ label: st.updates === "auto" ? "Turn auto off" : "Turn auto on", on: st.updates === "auto", off: busy, run: () => void quickStackAuto(st) });
      }
      if (st.updates !== "self") out.push({ label: "Update now", off: busy, run: () => void quickStackUpdate(st) });
      return out;
    }
    const c = item.container;
    if (c.own) return [{ label: "OpsDesk itself", off: true, run: () => {} }];
    if (!up(c)) return [{ label: "Start", off: busy, run: () => void quickContainer(item.hostId, c, "start") }];
    return [
      { label: "Restart", off: busy, run: () => void quickContainer(item.hostId, c, "restart") },
      { label: "Stop", danger: true, off: busy, run: () => void quickContainer(item.hostId, c, "stop") },
    ];
  }

  const noDocker = docker.answered && !!servers?.length && servers.every((s) => !answers[s.host_id].docker && !answers[s.host_id].error);
  const notes = noDocker ? ["No containers found: none of your managed servers runs Docker."] : [];
  const stale = checksStaleNote(services);

  usePlus(() => [
    { label: "Stack", run: startStack },
    { label: "Check an address", run: () => void addCheck() },
    { label: "Find what runs on your servers", run: () => void openFindApps() },
    { label: "Registry", run: connectRegistry },
  ]);

  return (
    <div class="ap-screen">
      <PageHead
        title="Docker"
        status={status?.text}
        tone={status?.tone}
        tabs={dockerTabs(part === "containers" ? "containers" : "stacks")}
        actions={part === "stacks" ? <button type="button" class="ap-btn" onClick={() => openPage("/stacks")}>Make or change a stack</button> : undefined}
      />
      <div class="ap-content">
      {stale && <p class="ap-flash ap-warn" role="status">{stale}</p>}
      {flash && (
        <p class={flash.bad ? "ap-flash ap-err" : "ap-flash ap-ok"} role={flash.bad ? "alert" : "status"}>
          {flash.text}{" "}
          <button type="button" class="ap-linkbtn" onClick={() => setFlash(null)}>Dismiss</button>
        </p>
      )}
      <div class={`ph-split ap-body${opened ? " ap-open" : ""}`}>
        <AppsList
          part={part}
          items={filterItems(items, query)}
          query={query}
          onQuery={setQuery}
          selected={selected}
          onSelect={setSelected}
          onOpen={open}
          onContext={(item, x, y) => {
            if (menuFor(item).length) setMenu({ x, y, item });
          }}
          onDelete={(item) => {
            if (item.kind === "check") void removeCheckAsk(item.check);
          }}
          onEnter={(key) => (onPhone() ? open(key) : detailRef.current?.focus())}
          onEscape={() => setQuery("")}
          loading={loading}
          errors={errors}
          notes={notes}
        />
        <section class="ap-detail" ref={detailRef} tabIndex={-1} aria-label={chosen ? `${chosen.name} details` : "Details"}>
          {opened && <button type="button" class="ap-linkbtn phone-back" onClick={() => closeItem(listPath)}>Back to the list</button>}
          {!chosen && missingNamedCheck && (
            <div>
              <p class="ap-err" role="alert">That check does not exist.</p>
              <button type="button" class="ap-btn" onClick={() => openPage("/apps")}>Back to Docker</button>
            </div>
          )}
          {!chosen && !missingNamedCheck && (
            <p class="ap-muted">
              {opened && onPhone() && !loading && docker.answered ? "It is not here any more." : items.length ? "Choose one on the left." : loading ? "Loading…" : "Nothing here yet. The + at the top adds a stack or an address, or finds what runs on your servers."}
            </p>
          )}
          {chosen?.kind === "check" && (
            <CheckDetail
              key={chosen.check.id}
              s={chosen.check}
              onChanged={() => void loadServices()}
              onEdit={(s) => void editCheck(s)}
              onRemoved={(s) => {
                setSelected(null);
                setFlash({ text: `${s.name} removed.` });
                if (opened && onPhone()) closeItem(listPath);
              }}
            />
          )}
          {chosen?.kind === "stack" && (
            <StackDetail
              key={chosen.key}
              row={chosen.row}
              containerError={answers[chosen.row.hostId]?.error ?? ""}
              hostAddress={hostAddress(chosen.row.hostId)}
              onRefresh={() => {
                void loadFleet();
                retryHost(chosen.row.hostId);
              }}
              onRetryContainers={() => retryHost(chosen.row.hostId)}
              onSelectContainer={(c) => open(containerKey(chosen.row.hostId, c.name))}
              onContainerChanged={(c) => updateContainer(chosen.row.hostId, c)}
              onEditCheck={(s) => void editCheck(s)}
              onRemovedCheck={(s) => setFlash({ text: `${s.name} removed.` })}
            />
          )}
          {chosen?.kind === "container" && (
            <ContainerDetail
              key={chosen.key}
              server={serverFor(chosen.hostId, chosen.serverName)}
              box={chosen.container}
              hostAddress={hostAddress(chosen.hostId)}
              onChanged={(c) => updateContainer(chosen.hostId, c)}
              onStack={
                chosen.container.stack
                  ? () => {
                      openPage(`/apps/stacks/${encodeURIComponent(chosen.hostId)}/${encodeURIComponent(chosen.container.stack)}`);
                      setSelected(stackRowKey(chosen.hostId, chosen.container.stack));
                    }
                  : undefined
              }
            />
          )}
        </section>
      </div>
      </div>
      {menu && (
        <RowMenu
          x={menu.x}
          y={menu.y}
          title={menu.item.name}
          items={menuFor(menu.item)}
          onClose={() => setMenu(null)}
        />
      )}
    </div>
  );
}
