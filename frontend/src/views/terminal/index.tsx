// /app/terminal: one shell, filling its own browser tab. ?host= starts one, ?s= is a running one, so a
// reload comes back to the same shell. TerminalMenu is the icon in the top bar that opens these tabs.
import { leaveTerminalMark, takeTerminalMark } from "./mark";
import { ArrowLeft, SquareTerminal } from "lucide-preact";
import type { ComponentType } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { call, read, IN_APP } from "../../api";
import { ago } from "../../format";
import { useDismiss } from "../../dismiss";
import { BASE } from "../../router";
import "../../../desktop/screens/devices/phone-machines.css";
import { reloadOnce } from "../../crash";
import { failText } from "../../crash";
import { APP_NAME } from "../../brand";

type Target = { host_id: string; name: string; address: string; user: string; problem: string };
type Open = { id: string; host_id: string; name: string; started: number };
type Targets = { locked: string; hosts: Target[]; sessions: Open[] };
type ScreenProps = { id: string; name: string; onEnd: () => void };

/** Its own tab, except in the installed app: that has no tabs. */
export const terminalTarget = IN_APP || matchMedia("(display-mode: standalone)").matches ? "_self" : "_blank";
export const terminalHref = (hostId: string) => `/app/terminal?host=${encodeURIComponent(hostId)}`;

type ChoicePick = { onSession?: (s: Open) => void; onHost?: (hostId: string) => void };

function Choices({ data, onSession, onHost }: { data: Targets } & ChoicePick) {
  if (data.locked)
    return (
      <>
        <p>{data.locked}</p>
        <a href="/app/settings/security"><span>Open Security</span></a>
      </>
    );
  const off = data.hosts.filter((h) => h.problem);
  return (
    <>
      {data.sessions.length > 0 && <p>Still open</p>}
      {data.sessions.map((s) => (
        <a
          key={s.id}
          href={`/app/terminal?s=${s.id}`}
          target={onSession ? undefined : terminalTarget}
          onClick={onSession ? (e) => { e.preventDefault(); onSession(s); } : undefined}
        >
          <span>{s.name}</span>
          <span class="s">{ago(s.started)}</span>
        </a>
      ))}
      <p>{data.hosts.length ? "New shell on" : "No managed servers yet"}</p>
      {data.hosts.filter((h) => !h.problem).map((h) => (
        <a
          key={h.host_id}
          href={terminalHref(h.host_id)}
          target={onHost ? undefined : terminalTarget}
          onClick={(e) => {
            if (onHost) {
              e.preventDefault();
              onHost(h.host_id);
            } else leaveTerminalMark(h.host_id);
          }}
        >
          <span>{h.name}</span>
          <span class="s num">{h.user}@{h.address}</span>
        </a>
      ))}
      {off.length > 0 && <p class="off">Not on {off.map((h) => h.name).join(", ")}. {off[0].problem}</p>}
      {!data.hosts.length && <a href="/app/add"><span>Add a server</span></a>}
    </>
  );
}

export function TerminalMenu() {
  const [open, setOpen] = useState(false);
  const [data, setData] = useState<Targets | null>(null);
  const [err, setErr] = useState("");
  const box = useRef<HTMLDivElement>(null);
  useDismiss(box, open, () => setOpen(false));
  useEffect(() => {
    if (!open) return;
    setErr("");
    read<Targets>("terminal.targets").then(setData, (e) => setErr(failText(e)));
  }, [open]);
  return (
    <div class="tab tty-menu" ref={box} onClick={(e) => (e.target as HTMLElement).closest(".menu a") && setOpen(false)}>
      <button type="button" class="tb-btn" aria-label="Terminal" title="Terminal" aria-expanded={open} onClick={() => setOpen(!open)}>
        <SquareTerminal size={18} aria-hidden="true" />
      </button>
      {open && <div class="menu" role="menu">{err ? <p role="alert">{err}</p> : data ? <Choices data={data} /> : <p>Loading…</p>}</div>}
    </div>
  );
}

export function TerminalPage() {
  const [data, setData] = useState<Targets | null>(null);
  const [now, setNow] = useState<Open | null>(null);
  const [ended, setEnded] = useState(false);
  const [err, setErr] = useState("");
  const [guest, setGuest] = useState(0);
  const [pendingHost, setPendingHost] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [Screen, setScreen] = useState<ComponentType<ScreenProps> | null>(null);
  const asked = useRef(false);

  async function start(hostId: string, guestId = 0) {
    if (busy) return;
    setBusy(true);
    setErr("");
    try {
      const input: Record<string, unknown> = { host_id: hostId };
      if (guestId) input.guest = guestId;
      const s = await call<{ id: string; name: string }>("terminal.open", input);
      const q = new URLSearchParams({ s: s.id });
      if (guestId) q.set("guest", String(guestId));
      history.replaceState(history.state, "", `${BASE}/terminal?${q}`); // a reload returns to it, not to a second shell
      setGuest(guestId);
      setEnded(false);
      setNow({ ...s, host_id: hostId, started: Date.now() / 1000 });
    } catch (e) {
      setErr(failText(e));
    } finally {
      setBusy(false);
    }
  }

  async function endSession() {
    if (!now || busy) return;
    setBusy(true);
    try {
      await call("terminal.close", { id: now.id });
    } catch (e) {
      setErr(failText(e));
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    if (asked.current) return;
    asked.current = true;
    import("./screen").then((m) => setScreen(() => m.default), () => reloadOnce() || setErr("Could not load the terminal. Reload the page."));
    read<Targets>("terminal.targets").then(
      (d) => {
        setData(d);
        const q = new URLSearchParams(location.search);
        const g = Number(q.get("guest") || 0) || 0;
        setGuest(g);
        const running = d.sessions.find((s) => s.id === q.get("s"));
        if (running) setNow(running);
        else if (q.get("s")) setErr("That shell has ended. Choose a server to start a new one.");
        else if (q.get("host") && !d.locked) {
          const hostId = q.get("host")!;
          if (takeTerminalMark(hostId)) void start(hostId, g);
          else setPendingHost(hostId);
        }
      },
      (e) => setErr(failText(e)),
    );
  }, []);
  const host = data?.hosts.find((h) => h.host_id === now?.host_id);
  useEffect(() => {
    document.title = now ? `${now.name} · Terminal` : `Terminal · ${APP_NAME}`;
  }, [now]);
  function openSession(s: Open) {
    setErr("");
    setEnded(false);
    setNow(s);
    history.replaceState(history.state, "", `${BASE}/terminal?s=${s.id}`);
  }
  function openHost(hostId: string) {
    history.replaceState(history.state, "", `${BASE}/terminal`); // start() puts the new session in the address
    void start(hostId);
  }

  return (
    <div class="ttypage">
      <header>
        <a class="tb-btn" href="/app" aria-label="Back to OpsDesk" title="Back to OpsDesk"><ArrowLeft size={18} aria-hidden="true" /></a>
        <h1>{now?.name ?? "Terminal"}</h1>
        {host && <span class="s num">{host.user}@{host.address}</span>}
        <span class="sp" />
        {now && ended && <button type="button" class="bt" disabled={busy} onClick={() => void start(now.host_id, guest)}>{busy ? "Opening…" : "New shell"}</button>}
        {now && !ended && <button type="button" class="bt" disabled={busy} onClick={() => void endSession()}>{busy ? "Ending…" : "End session"}</button>}
      </header>
      {err && <p class="error" role="alert">{err}</p>}
      {now && Screen && <Screen key={now.id} id={now.id} name={now.name} onEnd={() => setEnded(true)} />}
      {!now && pendingHost && data && !data.locked && (
        <main class="pn tty-pick menu">
          <button type="button" class="btn" disabled={busy} onClick={() => { const h = pendingHost; setPendingHost(null); void start(h, guest); }}>
            Open a shell on {data.hosts.find((h) => h.host_id === pendingHost)?.name ?? pendingHost}
          </button>
        </main>
      )}
      {!now && data && !pendingHost && (data.locked || err || !location.search.includes("host=")) && (
        <main class="pn tty-pick menu">
          <Choices data={data} {...(terminalTarget === "_self" ? { onSession: openSession, onHost: openHost } : {})} />
        </main>
      )}
    </div>
  );
}
