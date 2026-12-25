// Security (check-ups, weaknesses, blocked addresses, OpsDesk's own hardening) and, under Settings,
// Signing in: one screen, two sets of parts.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../../src/api";
import { currentPath, replaceSearch, useSearch } from "../../../src/router";
import { useDevices } from "../../../src/store";
import { openPage } from "../../nav";
import { onPhone } from "../../bridge";
import { openItem, useItemScroll } from "../apps/phone";
import { usePhone } from "../stream/phone";
import { Cves } from "../updates/cves";
import "../updates/updates.css";
import { usePlus } from "../../../src/plus";
import { overviewState, stateOf, toFixRows, useOverview } from "../../../src/views/security/data";
import { useTick } from "../../../src/store";
import type { Tone } from "../../../src/types";
import { toneClass } from "../../pieces";
import { ConnectedAppsPane, type AppTokensView } from "./apps";
import { Blocked } from "./crowdsec";
import { HardeningPane, type Hardening } from "./hardening";
import { FixFirstPane, ServerDetail } from "./server";
import { PasskeysPane, SessionsPane, SignInPane, type SecurityView } from "./signin";
import { ErrorLine, Loading, useLoader, usePartRun } from "./ui";
import { PageHead } from "../../../src/page-head";
import "./security.css";

const SIGN_IN = ["signin", "passkeys", "sessions", "apps"];

function initialPart(path: string): string {
  const base = path.split("?")[0];
  if (base.startsWith("/settings/security/opsdesk") || /^\/updates\/security\/(opsdesk|self)(\/|$)/.test(base)) {
    return "opsdesk";
  }
  const own = /^\/settings\/security\/([^/]+)/.exec(base)?.[1] ?? "";
  if (base.startsWith("/settings/security")) return SIGN_IN.includes(own) ? own : "signin";
  const match = /^\/updates\/security\/([^/]+)/.exec(base);
  if (match) {
    try {
      return decodeURIComponent(match[1]);
    } catch {
      return match[1];
    }
  }
  return "fixes";
}

/** The list on its own: no part is named in the address. */
const isList = (path: string) => /^\/(updates|settings)\/security\/?$/.test(path.split("?")[0]);

type PartRow = { id: string; label: string; state: string; tone: Tone; group: string };

export function Screen({ path }: { path: string }) {
  const search = new URLSearchParams(useSearch());
  const weak = search.get("cves"); // "" is every server
  const addPasskey = search.get("add") === "passkey"; // from the Android app
  const wanted = () => (weak === null ? initialPart(path) : "cves");
  const [part, setPart] = useState(wanted);
  const [cveServer, setCveServer] = useState(weak ?? "");
  const { devices } = useDevices();
  const [openConnect, setOpenConnect] = useState(false);
  useEffect(() => {
    setPart(wanted());
    setCveServer(weak ?? "");
  }, [path, weak]);
  const signingIn = path.startsWith("/settings/security") && !path.startsWith("/settings/security/opsdesk");
  const [addingPasskey, setAddingPasskey] = useState(false);
  // On a phone the list and the chosen part take turns, and the address says which.
  const phone = usePhone();
  const listOnly = phone && weak === null && isList(path);
  const opened = phone && !listOnly;
  useItemScroll(opened ? part : "");
  useEffect(() => {
    if (!addPasskey || !signingIn) return;
    setAddingPasskey(true);
    replaceSearch({}); // coming back here must not open it again
    pick("passkeys");
  }, [addPasskey, signingIn]);

  usePlus(() => (signingIn ? [{ label: "Connected app", run: () => { pick("apps"); setOpenConnect(true); } }] : []));

  const security = useLoader<SecurityView>(() => read<SecurityView>("security.view"), []);
  const apps = useLoader<AppTokensView>(() => read<AppTokensView>("app_tokens.list"), []);
  const hardening = useLoader<Hardening>(() => read<Hardening>("security.hardening"), []);
  const overview = useOverview();
  const securityAct = usePartRun(security.reload);
  const signOut = usePartRun(undefined, false);
  useTick(30);

  const sec = security.data;
  const overviewData = overview.data;
  const csEntries = (overviewData?.servers ?? []).filter((s) => !!s.crowdsec);

  const parts: PartRow[] = [
    {
      id: "signin",
      label: "Signing in",
      group: "Sign-in",
      state: sec ? (sec.totp_enabled ? `On, ${sec.recovery_left} codes left` : "No 2FA") : security.error ? "Not available" : "Loading…",
      tone: sec ? (sec.totp_enabled ? (sec.recovery_left <= 2 ? "warn" : "ok") : "warn") : security.error ? "bad" : "idle",
    },
    {
      id: "passkeys",
      label: "Passkeys",
      group: "Sign-in",
      state: sec
        ? sec.passkeys_why
          ? "Not available"
          : sec.passkeys.length
            ? `${sec.passkeys.length} saved`
            : "None"
        : security.error
          ? "Not available"
          : "Loading…",
      tone: sec ? (sec.passkeys_why ? "warn" : sec.passkeys.length ? "ok" : "idle") : security.error ? "bad" : "idle",
    },
    {
      id: "sessions",
      label: "Signed-in browsers",
      group: "Sign-in",
      state: sec ? `${sec.sessions.length} signed in` : security.error ? "Not available" : "Loading…",
      tone: security.error ? "bad" : "idle",
    },
    {
      id: "apps",
      label: "Connected apps",
      group: "Sign-in",
      state: apps.data ? (apps.data.tokens.length ? `${apps.data.tokens.length} connected` : "None") : apps.error ? "Not available" : "Loading…",
      tone: apps.data ? (apps.data.tokens.length ? "ok" : "idle") : apps.error ? "bad" : "idle",
    },
  ];
  if (!hardening.data || hardening.data.applicable) {
    const loose = hardening.data?.checks.filter((c) => c.state === "warn").length ?? 0;
    const hardeningState = hardening.data
      ? loose
        ? `${loose} to tighten`
        : "Confined"
      : hardening.error
        ? "Not available"
        : "Loading…";
    const hardeningTone: Tone = hardening.data ? (loose ? "warn" : "ok") : hardening.error ? "bad" : "idle";
    parts.push({
      id: "hardening",
      label: "Container hardening",
      group: "Check-up",
      state: hardeningState,
      tone: hardeningTone,
    });
  }

  const fixState: { label: string; tone: Tone } = overviewData
    ? overviewState(overviewData)
    : overview.error
      ? { label: "Not available", tone: "bad" }
      : { label: "Loading…", tone: "idle" };
  parts.push({
    id: "fixes",
    label: "Fix first",
    group: "Check-up",
    state: overviewData && toFixRows(overviewData).length ? `${toFixRows(overviewData).length} to fix` : fixState.label,
    tone: fixState.tone,
  });
  parts.push({ id: "cves", label: "Known weaknesses", group: "Check-up", state: "CVEs", tone: "idle" });

  if (overviewData) {
    const selfSt = stateOf({
      checked_at: overviewData.updated_at,
      reachable: true,
      counts: overviewData.opsdesk_counts,
    });
    parts.push({ id: "opsdesk", label: "OpsDesk itself", group: "Servers", state: selfSt.label, tone: selfSt.tone });
    for (const s of overviewData.servers) {
      const st = stateOf(s);
      parts.push({ id: s.host_id, label: s.name, group: "Servers", state: st.label, tone: st.tone });
    }
    if (csEntries.length) {
      parts.push({
        id: "crowdsec",
        label: "Blocked addresses",
        group: "Check-up",
        state: `${csEntries.length} machine${csEntries.length === 1 ? "" : "s"}`,
        tone: "idle",
      });
    }
  } else {
    parts.push({
      id: "opsdesk",
      label: "OpsDesk itself",
      group: "Servers",
      state: overview.error ? "Not available" : "Loading…",
      tone: overview.error ? "bad" : "idle",
    });
  }

  function pick(id: string) {
    const list = signingIn ? "/settings/security" : "/updates/security";
    // The CVEs have a list and items of their own, which must be able to tell their steps from this one.
    if (onPhone() && id === "cves") openPage(`${list}/cves`);
    else if (onPhone() && currentPath() !== `${list}/${encodeURIComponent(id)}`) openItem(`${list}/${encodeURIComponent(id)}`, list);
    setPart(id);
    securityAct.clear();
  }

  const ORDER = ["fixes", "cves", "crowdsec", "hardening"];
  const place = (p: PartRow) => (ORDER.includes(p.id) ? ORDER.indexOf(p.id) : ORDER.length);
  const listed = parts
    .filter((p) => (signingIn ? SIGN_IN.includes(p.id) : !SIGN_IN.includes(p.id)))
    .map((p) => (signingIn ? { ...p, group: "Signing in" } : p))
    .sort((a, b) => place(a) - place(b));

  function onSideKey(e: KeyboardEvent) {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp" && e.key !== "Home" && e.key !== "End") return;
    const i = listed.findIndex((p) => p.id === part);
    if (i < 0) return;
    const next =
      e.key === "Home"
        ? 0
        : e.key === "End"
          ? listed.length - 1
          : e.key === "ArrowDown"
            ? Math.min(listed.length - 1, i + 1)
            : Math.max(0, i - 1);
    if (next === i) return;
    e.preventDefault();
    pick(listed[next].id);
  }

  const groups = [...new Set(listed.map((p) => p.group))];
  const chosen = opened ? listed.find((p) => p.id === part) : undefined;

  return (
    <>
      {chosen ? (
        <PageHead
          back={{ label: signingIn ? "Signing in" : "Security", href: signingIn ? "/app/settings/security" : "/app/updates/security" }}
          title={chosen.label}
          status={chosen.id === "cves" || chosen.id === "crowdsec" ? "" : chosen.state}
          tone={chosen.tone === "bad" || chosen.tone === "warn" ? chosen.tone : undefined}
        />
      ) : <PageHead
        title={signingIn && phone ? "Signing in" : "Security"}
        status={signingIn && phone ? "" : overview.error ? "Security data is not available" : overviewData ? overviewState(overviewData).label : "Loading security"}
        tone={overview.error || (overviewData && overviewState(overviewData).tone === "bad") ? "bad" : overviewData && overviewState(overviewData).tone === "warn" ? "warn" : undefined}
      />}
      <div class={`se-screen ph-split${chosen ? " se-opened" : ""}`}>
      {!opened && <div
        class="se-side"
        role="listbox"
        tabIndex={0}
        aria-label="Security parts"
        aria-activedescendant={`se-part-${part}`}
        onKeyDown={onSideKey}
      >
        {groups.map((group) => (
          <div class="se-group" key={group}>
            {!(signingIn && phone) && <div class="se-grouphead">{group}</div>}
            <div class="se-parts">
              {listed
                .filter((p) => p.group === group)
                .map((p) => (
                  <button
                    key={p.id}
                    id={`se-part-${p.id}`}
                    type="button"
                    role="option"
                    aria-selected={part === p.id}
                    tabIndex={-1}
                    class={`se-part${part === p.id ? " on" : ""}`}
                    title={`${p.label}: ${p.state}`}
                    onClick={() => pick(p.id)}
                  >
                    <span class="se-partlabel">{p.label}</span>
                    <span class={`se-partstate ${toneClass(p.tone)}`}>{p.state}</span>
                  </button>
                ))}
            </div>
          </div>
        ))}
        <button type="button" class="dk-link" onClick={() => openPage(signingIn ? "/updates/security" : "/settings/security")}>
          {signingIn ? "Security check-ups" : "Signing in"}
        </button>
      </div>}

      {!listOnly && <div class="se-body">
        {part === "cves" && <div class="up-fill"><Cves devices={devices} server={cveServer} setServer={setCveServer} /></div>}
        {part === "signin" && (
          sec ? (
            <SignInPane data={sec} act={securityAct} />
          ) : security.error ? (
            <ErrorLine text={security.error} retry={() => void security.reload()} />
          ) : (
            <Loading />
          )
        )}
        {part === "passkeys" && (
          sec ? (
            <PasskeysPane data={sec} act={securityAct} adding={addingPasskey} onAdding={() => setAddingPasskey(false)} />
          ) : security.error ? (
            <ErrorLine text={security.error} retry={() => void security.reload()} />
          ) : (
            <Loading />
          )
        )}
        {part === "sessions" && (
          sec ? (
            <SessionsPane sessions={sec.sessions} signOut={signOut} />
          ) : security.error ? (
            <ErrorLine text={security.error} retry={() => void security.reload()} />
          ) : (
            <Loading />
          )
        )}
        {part === "apps" && (
          <ConnectedAppsPane
            data={apps.data}
            error={apps.error}
            reload={async () => { await apps.reload(); }}
            openConnect={openConnect}
            onConnectHandled={() => setOpenConnect(false)}
          />
        )}
        {part === "hardening" && (
          <HardeningPane data={hardening.data} error={hardening.error} reload={hardening.reload} />
        )}
        {part === "fixes" && (
          <FixFirstPane
            data={overviewData}
            error={overview.error}
            reload={overview.reload}
            goPart={pick}
          />
        )}
        {part === "crowdsec" && overviewData && (
          <Blocked
            machines={csEntries}
            without={overviewData.servers.filter((s) => !s.crowdsec && s.checked_at && s.reachable)}
            unchecked={overviewData.servers.filter((s) => !s.crowdsec && !(s.checked_at && s.reachable))}
            onChanged={() => void overview.reload()}
          />
        )}
        {part !== "signin" &&
          part !== "passkeys" &&
          part !== "sessions" &&
          part !== "apps" &&
          part !== "hardening" &&
          part !== "fixes" &&
          part !== "crowdsec" &&
          part !== "cves" && (
            <ServerDetail
              key={part}
              hostId={part}
              data={overviewData}
              error={overview.error}
              reload={overview.reload}
              goPart={pick}
            />
          )}
      </div>}
    </div>
    </>
  );
}
