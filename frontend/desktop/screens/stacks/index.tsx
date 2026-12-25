// Stacks: a server's stacks on the left, the chosen one on the right, and a two-step form for making or changing one.
import { useCallback, useEffect, useState } from "preact/hooks";
import { MoreHorizontal } from "lucide-preact";
import { read } from "../../../src/api";
import { onPhone } from "../../bridge";
import { closeItem, openItem, useItemScroll } from "../apps/phone";
import { useDocker } from "../../../src/docker-data";
import { PageHead } from "../../../src/page-head";
import { dockerStatus } from "../../../src/views/docker/status";
import { dockerTabs } from "../../../src/views/docker/tabs";
import { openPage } from "../../nav";
import { errText } from "../../pieces";
import { StackPane } from "./detail";
import { StackForm, type ChangeInfo } from "./form";
import { StackMenu, type MenuAction, type StackMenuAt } from "./menu";
import { askRemove } from "./remove";
import { useStackActions } from "./use-stack-actions";
import { errCode, runningCount, stackState, type Server, type StackDetail, type StackRow } from "./types";
import "./sk.css";
import "../apps/phone-docker-work.css";

type View = { kind: "list" } | { kind: "form"; change: ChangeInfo | null };

/** `turning`: on a phone the list and the chosen stack take turns. The website keeps them under each other. */
export function Screen({ path, turning = true }: { path: string; turning?: boolean }) {
  const status = dockerStatus(useDocker());
  const wanted = path.split("/").filter(Boolean)[1] ?? "";
  const [servers, setServers] = useState<Server[] | null>(null);
  const [serversError, setServersError] = useState("");
  const [hostId, setHostId] = useState("");
  const [stacks, setStacks] = useState<StackRow[] | null>(null);
  const [stacksError, setStacksError] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [detail, setDetail] = useState<{ name: string; data: StackDetail } | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<{ name: string; text: string; code: string } | null>(null);
  const [view, setView] = useState<View>({ kind: "list" });
  const [menu, setMenu] = useState<StackMenuAt | null>(null);
  const [flash, setFlash] = useState<{ text: string; bad?: boolean } | null>(null);
  const [tick, setTick] = useState(0);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  const acts = useStackActions(hostId, reload);
  const server = servers?.find((s) => s.host_id === hostId) ?? null;

  // On a phone, in the app, a stack named in the address covers the list.
  const opened = turning && !!wanted && !serversError && !stacksError && servers?.length !== 0;
  const turns = () => turning && onPhone();
  useItemScroll(!turning ? "" : view.kind === "form" ? "form" : opened ? wanted : "");
  function open(name: string) {
    setSelected(name);
    if (turns() && name !== wanted) openItem(`/stacks/${encodeURIComponent(name)}`, "/stacks");
  }

  useEffect(() => {
    let stop = false;
    setServersError("");
    read<{ servers: Server[] }>("docker.servers").then(
      (r) => {
        if (stop) return;
        setServers(r.servers);
        setHostId((h) => (h && r.servers.some((s) => s.host_id === h) ? h : (r.servers[0]?.host_id ?? "")));
      },
      (e) => {
        if (stop) return;
        setServers([]);
        setServersError(errText(e));
      },
    );
    return () => {
      stop = true;
    };
  }, [tick]);

  useEffect(() => {
    if (!hostId) {
      setStacks(null);
      return;
    }
    let stop = false;
    setStacksError("");
    read<{ stacks: StackRow[] }>("docker.stacks", { host_id: hostId }).then(
      (r) => {
        if (stop) return;
        setStacks(r.stacks);
        setSelected((sel) =>
          sel && r.stacks.some((s) => s.name === sel)
            ? sel
            : wanted && r.stacks.some((s) => s.name === wanted)
              ? wanted
              : wanted && turns()
                ? null // another stack in its place would mislead
                : (r.stacks[0]?.name ?? null),
        );
      },
      (e) => {
        if (stop) return;
        setStacks([]);
        setStacksError(errText(e));
      },
    );
    return () => {
      stop = true;
    };
  }, [hostId, tick, wanted]);

  useEffect(() => {
    if (!hostId || !selected) {
      setDetail(null);
      return;
    }
    let stop = false;
    setDetailLoading(true);
    setDetailError(null);
    read<StackDetail>("docker.stack", { host_id: hostId, name: selected }).then(
      (r) => {
        if (stop) return;
        setDetail({ name: selected, data: r });
        setDetailLoading(false);
      },
      (e) => {
        if (stop) return;
        setDetail(null);
        setDetailError({ name: selected, text: errText(e), code: errCode(e) });
        setDetailLoading(false);
      },
    );
    return () => {
      stop = true;
    };
  }, [hostId, selected, tick]);

  function pickHost(id: string) {
    setHostId(id);
    setSelected(null);
    setStacks(null);
    setDetail(null);
    setFlash(null);
    acts.clear();
  }

  async function openChange(name: string) {
    setSelected(name);
    const have = detail?.name === name ? detail.data : null;
    if (have) {
      setView({ kind: "form", change: { name, compose: have.compose, envKeys: have.env_keys, linked: have.vault_refs } });
      return;
    }
    try {
      const d = await read<StackDetail>("docker.stack", { host_id: hostId, name });
      setView({ kind: "form", change: { name, compose: d.compose, envKeys: d.env_keys, linked: d.vault_refs } });
    } catch (e) {
      // The page on the right reads it too and says what is wrong, with the security link for two-factor.
      setFlash({ text: errText(e), bad: true });
    }
  }

  async function removeOne(name: string) {
    if (!server) return;
    const text = await askRemove(server, name);
    if (!text) return;
    setFlash({ text });
    if (selected === name) setSelected(null);
    if (opened && turns()) closeItem("/stacks");
    reload();
  }

  function menuFor(name: string): MenuAction[] {
    const row = stacks?.find((s) => s.name === name);
    const running = !!row?.containers.some((c) => c.state === "running" || c.state === "restarting");
    const hasOwnContainer = !!row?.containers.some((c) => c.own);
    return [
      { label: "Open", run: () => open(name) },
      running
        ? {
            label: "Stop",
            run: () => {
              open(name); // its page shows the answer
              void acts.stop(name);
            },
          }
        : {
            label: "Start",
            run: () => {
              open(name);
              void acts.start(name);
            },
          },
      { label: "Change", run: () => void openChange(name) },
      ...(row && row.containers.length && !hasOwnContainer
        ? [{ label: "Restart", run: () => { open(name); void acts.restart(name); } }]
        : []),
      { label: "Remove", danger: true, run: () => void removeOne(name) },
    ];
  }

  function listKeys(e: KeyboardEvent) {
    const rows = [...((e.currentTarget as HTMLElement).querySelectorAll<HTMLElement>('[role="option"]') ?? [])];
    if (!rows.length) return;
    const at = rows.indexOf(document.activeElement as HTMLElement);
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      rows[Math.max(0, Math.min(rows.length - 1, at + (e.key === "ArrowDown" ? 1 : -1)))]?.focus();
    } else if (e.key === "Home" || e.key === "End") {
      e.preventDefault();
      rows[e.key === "Home" ? 0 : rows.length - 1]?.focus();
    } else if (e.key === "Delete") {
      const name = rows[at]?.dataset.name;
      if (!name) return;
      e.preventDefault();
      void removeOne(name);
    }
  }

  return (
    <div class="dk-page sk-screen">
      <PageHead
        title="Docker"
        status={status?.text}
        tone={status?.tone}
        tabs={dockerTabs("stacks")}
        actions={view.kind === "list" ? (
          <button
            type="button"
            class="dk-btn primary"
            data-plus="Stack"
            disabled={!hostId}
            onClick={() => setView({ kind: "form", change: null })}
          >
            New stack
          </button>
        ) : undefined}
      />
      <div class="sk-content">
      {flash && view.kind === "list" && (
        <p class={flash.bad ? "sk-flash dk-err" : "sk-flash dk-ok"} role={flash.bad ? "alert" : "status"}>
          {flash.text}{" "}
          <button type="button" class="dk-link" onClick={() => setFlash(null)}>
            Dismiss
          </button>
        </p>
      )}

      {view.kind === "form" && server ? (
        <StackForm
          key={view.change?.name ?? "new"}
          host={server}
          change={view.change}
          onClose={(saved) => {
            setView({ kind: "list" });
            if (saved) {
              setSelected(saved.name);
              setFlash({ text: saved.text });
              reload();
            }
          }}
        />
      ) : (
        <div class={`ph-split sk-body${turning ? " sk-turns" : ""}${opened ? " sk-open" : ""}`}>
          {opened && <button type="button" class="dk-link phone-back" onClick={() => closeItem("/stacks")}>Back to the list</button>}
          <aside class="sk-side" aria-label="Stacks by server">
            <label class="sk-pick">
              <span>Server</span>
              <select value={hostId} onChange={(e) => pickHost(e.currentTarget.value)} disabled={!servers?.length}>
                {(servers ?? []).map((s) => (
                  <option key={s.host_id} value={s.host_id}>
                    {s.name}
                  </option>
                ))}
              </select>
            </label>
            {serversError ? (
              <div class="sk-pad">
                <p class="dk-err" role="alert">
                  {serversError}
                </p>
                <button type="button" class="dk-btn" onClick={reload}>
                  Try again
                </button>
              </div>
            ) : servers === null ? (
              <p class="sk-pad dk-muted" role="status">
                Loading…
              </p>
            ) : servers.length === 0 ? (
              <div class="sk-pad">
                <p class="dk-muted">No managed servers yet.</p>
                <button type="button" class="dk-btn" onClick={() => openPage("/add")}>
                  Add a server
                </button>
              </div>
            ) : stacksError ? (
              <div class="sk-pad">
                <p class="dk-err" role="alert">
                  {stacksError}
                </p>
                <button type="button" class="dk-btn" onClick={reload}>
                  Try again
                </button>
              </div>
            ) : !hostId || stacks === null ? (
              <p class="sk-pad dk-muted" role="status">
                Loading…
              </p>
            ) : stacks.length === 0 ? (
              <div class="sk-pad">
                <p class="dk-muted">No stacks on {server?.name} yet.</p>
              </div>
            ) : (
              <>
                <div class="sk-sidehead">
                  <span>
                    {stacks.length} {stacks.length === 1 ? "stack" : "stacks"}
                  </span>
                  <span>{server?.name}</span>
                </div>
                <ul class="sk-list" role="listbox" aria-label={`Stacks on ${server?.name ?? ""}`} onKeyDown={listKeys}>
                  {stacks.map((s, i) => {
                    const state = stackState(s.containers);
                    const on = selected === s.name;
                    return (
                      <li key={s.name} role="presentation">
                        <div class="sk-rowwrap">
                          <button
                            type="button"
                            role="option"
                            data-name={s.name}
                            aria-selected={on}
                            tabIndex={on || (!selected && i === 0) ? 0 : -1}
                            class={`sk-row${on ? " on" : ""}`}
                            title={`${s.name}: ${state.text}`}
                            onClick={() => open(s.name)}
                            onContextMenu={(e) => {
                              e.preventDefault();
                              setMenu({ x: e.clientX, y: e.clientY, name: s.name });
                            }}
                          >
                            <span class="sk-rowname">{s.name}</span>
                            <span class="sk-rowstate">
                              {s.containers.length ? `${runningCount(s.containers)}/${s.containers.length}` : "0"}
                            </span>
                            <span class={`dk-dot ${state.tone}`} aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            class="sk-rowmore touch-more"
                            aria-label={`Actions for ${s.name}`}
                            aria-haspopup="menu"
                            onClick={(e) => {
                              const box = e.currentTarget.getBoundingClientRect();
                              setSelected(s.name);
                              setMenu({ x: box.left, y: box.bottom + 4, name: s.name });
                            }}
                          >
                            <MoreHorizontal size={18} aria-hidden="true" />
                          </button>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </>
            )}
          </aside>

          {selected && server ? (
            <StackPane
              name={selected}
              server={server.name}
              detail={detail?.name === selected ? detail.data : null}
              loading={detailLoading}
              error={detailError?.name === selected ? detailError.text : ""}
              errorCode={detailError?.name === selected ? detailError.code : ""}
              acts={acts}
              onChange={(name) => void openChange(name)}
              onRemove={(name) => void removeOne(name)}
              onRefresh={reload}
            />
          ) : (
            <section class="sk-detail" aria-label="Stack details">
              {serversError ? (
                <p class="dk-err" role="alert">
                  {serversError}
                </p>
              ) : servers && servers.length === 0 ? (
                <>
                  <p class="dk-muted">A stack runs on a managed server. Add one first.</p>
                  <button type="button" class="dk-btn" onClick={() => openPage("/add")}>
                    Add a server
                  </button>
                </>
              ) : stacksError ? (
                <p class="dk-muted">The stacks could not be read. The reason is on the left.</p>
              ) : stacks && stacks.length === 0 ? (
                <>
                  <p class="dk-muted">A stack is a group of containers OpsDesk makes from one compose file.</p>
                </>
              ) : stacks === null ? (
                <p class="dk-muted" role="status">
                  Loading…
                </p>
              ) : (
                <p class="dk-muted">{opened && turns() ? `${wanted} is not on ${server?.name ?? "this server"}. Go back to the list to choose another server.` : "Choose a stack on the left."}</p>
              )}
            </section>
          )}
        </div>
      )}
      </div>

      {menu && <StackMenu at={menu} items={menuFor(menu.name)} onClose={() => setMenu(null)} />}
    </div>
  );
}
